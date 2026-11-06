//! Base-layer index (M3): the metadata of a whole checkout in one mmap'd file.
//!
//! Layout (little endian):
//!
//! ```text
//! header    64 bytes   magic "RFSIDX02", n_nodes, n_projects, mtime_ns,
//!                      projects_off, strings_off, strings_len, n_converted
//! nodes     n_nodes x 64 bytes, node 0 = root
//! projects  n_projects x (off u32, len u32): gitdir paths in the string table
//! converted n_converted x (node u32, blake3 [u8; 32]), sorted by node
//! strings   names, symlink targets, gitdirs
//! ```
//!
//! Node (64 bytes):
//!
//! ```text
//! 0  parent u32      4  first_child u32   8  n_children u32
//! 12 name_off u32    16 name_len u16      18 kind u8   19 flags u8
//! 20 proj u32        24 size u64          32 oid [u8; 20]
//! 52 link_off u32    56 link_len u32      60 reserved
//! ```
//!
//! Flags: 1 = executable, 2 = converted (checkout conversion from
//! `.gitattributes`: the content is not the Git blob, see the converted
//! table), 4 = read-only (repo makes `<copyfile>` destinations read-only).
//! `size` is always the size as checked out.
//!
//! Nodes are in breadth-first order and the children of a directory are a
//! contiguous range sorted by name bytes, so lookup is a binary search and
//! readdir is a slice. Index `i` is FUSE inode `i + 1` (the root is inode 1).
//!
//! The index is written once at import and never changes; a new base (M5
//! `repo sync`) is a new index file.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use memmap2::Mmap;

const MAGIC: &[u8; 8] = b"RFSIDX02";
const CONV: usize = 36;
const F_EXEC: u8 = 1;
const F_CONVERTED: u8 = 2;
const F_READONLY: u8 = 4;
const HEADER: usize = 64;
const NODE: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    File = 0,
    Dir = 1,
    Symlink = 2,
}

impl Kind {
    pub(crate) fn from_u8(v: u8) -> Kind {
        match v {
            0 => Kind::File,
            1 => Kind::Dir,
            _ => Kind::Symlink,
        }
    }
}

/// One entry while building.
#[derive(Clone, Debug)]
pub struct Entry {
    pub kind: Kind,
    pub exec: bool,
    pub size: u64,
    pub oid: [u8; 20],
    pub proj: u32,
    /// Symlink target.
    pub link: Vec<u8>,
    /// BLAKE3 of the checked-out content when Git's checkout conversion
    /// (eol, filter, ident, working-tree-encoding) changes the blob.
    pub converted: Option<[u8; 32]>,
    pub readonly: bool,
}

impl Entry {
    pub fn dir() -> Entry {
        Entry {
            kind: Kind::Dir,
            exec: true,
            size: 0,
            oid: [0; 20],
            proj: u32::MAX,
            link: Vec::new(),
            converted: None,
            readonly: false,
        }
    }

    pub fn symlink(target: &[u8]) -> Entry {
        Entry {
            kind: Kind::Symlink,
            exec: false,
            size: target.len() as u64,
            oid: [0; 20],
            proj: u32::MAX,
            link: target.to_vec(),
            converted: None,
            readonly: false,
        }
    }
}

struct BNode {
    name: Vec<u8>,
    e: Entry,
    children: BTreeMap<Vec<u8>, usize>,
}

/// In-memory tree, written out with [`Builder::write`].
pub struct Builder {
    nodes: Vec<BNode>,
    projects: Vec<PathBuf>,
}

impl Default for Builder {
    fn default() -> Self {
        Builder::new()
    }
}

impl Builder {
    pub fn new() -> Builder {
        Builder {
            nodes: vec![BNode {
                name: Vec::new(),
                e: Entry::dir(),
                children: BTreeMap::new(),
            }],
            projects: Vec::new(),
        }
    }

    pub fn add_project(&mut self, gitdir: PathBuf) -> u32 {
        self.projects.push(gitdir);
        (self.projects.len() - 1) as u32
    }

    fn child_dir(&mut self, parent: usize, name: &[u8]) -> Result<usize> {
        if let Some(&c) = self.nodes[parent].children.get(name) {
            if self.nodes[c].e.kind != Kind::Dir {
                bail!("{} is not a directory", String::from_utf8_lossy(name));
            }
            return Ok(c);
        }
        let c = self.nodes.len();
        self.nodes.push(BNode {
            name: name.to_vec(),
            e: Entry::dir(),
            children: BTreeMap::new(),
        });
        self.nodes[parent].children.insert(name.to_vec(), c);
        Ok(c)
    }

    /// Insert `path` (relative, `/`-separated), creating parent directories.
    /// An existing entry at `path` is replaced unless both are directories
    /// (nested repo projects: the inner project's tree merges into the
    /// outer's directory).
    pub fn insert(&mut self, path: &[u8], e: Entry) -> Result<()> {
        let comps: Vec<&[u8]> = path
            .split(|&b| b == b'/')
            .filter(|c| !c.is_empty() && *c != b".")
            .collect();
        if comps.iter().any(|c| *c == b"..") {
            bail!("path with ..: {}", String::from_utf8_lossy(path));
        }
        let Some((last, dirs)) = comps.split_last() else {
            return Ok(()); // the root itself
        };
        let mut cur = 0;
        for d in dirs {
            cur = self
                .child_dir(cur, d)
                .with_context(|| format!("inserting {}", String::from_utf8_lossy(path)))?;
        }
        if let Some(&c) = self.nodes[cur].children.get(*last) {
            if e.kind == Kind::Dir && self.nodes[c].e.kind == Kind::Dir {
                return Ok(());
            }
            self.nodes[c].e = e;
            self.nodes[c].children.clear();
            return Ok(());
        }
        let c = self.nodes.len();
        self.nodes.push(BNode {
            name: last.to_vec(),
            e,
            children: BTreeMap::new(),
        });
        self.nodes[cur].children.insert(last.to_vec(), c);
        Ok(())
    }

    /// Look up a built entry (for copyfile, which copies another entry).
    pub fn get(&self, path: &[u8]) -> Option<&Entry> {
        let mut cur = 0;
        for c in path.split(|&b| b == b'/').filter(|c| !c.is_empty()) {
            cur = *self.nodes[cur].children.get(c)?;
        }
        Some(&self.nodes[cur].e)
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.len() == 1
    }

    /// Write the index atomically to `dest`. All base entries get `mtime_ns`.
    pub fn write(&self, dest: &Path, mtime_ns: u64) -> Result<()> {
        // Breadth-first order: children of each node end up contiguous.
        let mut order = vec![0usize];
        let mut parent = vec![0u32; self.nodes.len()];
        let mut first = vec![0u32; self.nodes.len()];
        let mut i = 0;
        while i < order.len() {
            let b = order[i];
            first[b] = order.len() as u32;
            for &c in self.nodes[b].children.values() {
                parent[c] = i as u32;
                order.push(c);
            }
            i += 1;
        }
        let mut strings: Vec<u8> = Vec::new();
        let mut nodes = Vec::with_capacity(order.len() * NODE);
        let mut converted = Vec::new();
        for (idx, &b) in order.iter().enumerate() {
            let n = &self.nodes[b];
            if strings.len() + n.name.len() + n.e.link.len() > u32::MAX as usize {
                bail!("string table over 4 GiB");
            }
            let name_off = strings.len() as u32;
            strings.extend_from_slice(&n.name);
            let link_off = strings.len() as u32;
            strings.extend_from_slice(&n.e.link);
            let mut rec = [0u8; NODE];
            rec[0..4].copy_from_slice(&parent[b].to_le_bytes());
            rec[4..8].copy_from_slice(&first[b].to_le_bytes());
            rec[8..12].copy_from_slice(&(n.children.len() as u32).to_le_bytes());
            rec[12..16].copy_from_slice(&name_off.to_le_bytes());
            if n.name.len() > u16::MAX as usize {
                bail!("name too long");
            }
            rec[16..18].copy_from_slice(&(n.name.len() as u16).to_le_bytes());
            rec[18] = n.e.kind as u8;
            let mut flags = 0;
            if n.e.exec {
                flags |= F_EXEC;
            }
            if n.e.readonly {
                flags |= F_READONLY;
            }
            if let Some(d) = n.e.converted {
                flags |= F_CONVERTED;
                converted.extend_from_slice(&(idx as u32).to_le_bytes());
                converted.extend_from_slice(&d);
            }
            rec[19] = flags;
            rec[20..24].copy_from_slice(&n.e.proj.to_le_bytes());
            rec[24..32].copy_from_slice(&n.e.size.to_le_bytes());
            rec[32..52].copy_from_slice(&n.e.oid);
            rec[52..56].copy_from_slice(&link_off.to_le_bytes());
            rec[56..60].copy_from_slice(&(n.e.link.len() as u32).to_le_bytes());
            nodes.extend_from_slice(&rec);
        }
        let mut projects = Vec::with_capacity(self.projects.len() * 8);
        for p in &self.projects {
            let b = p.as_os_str().as_bytes();
            projects.extend_from_slice(&(strings.len() as u32).to_le_bytes());
            projects.extend_from_slice(&(b.len() as u32).to_le_bytes());
            strings.extend_from_slice(b);
        }
        let projects_off = (HEADER + nodes.len()) as u64;
        let strings_off = projects_off + projects.len() as u64 + converted.len() as u64;
        let mut h = [0u8; HEADER];
        h[0..8].copy_from_slice(MAGIC);
        h[8..16].copy_from_slice(&(order.len() as u64).to_le_bytes());
        h[16..24].copy_from_slice(&(self.projects.len() as u64).to_le_bytes());
        h[24..32].copy_from_slice(&mtime_ns.to_le_bytes());
        h[32..40].copy_from_slice(&projects_off.to_le_bytes());
        h[40..48].copy_from_slice(&strings_off.to_le_bytes());
        h[48..56].copy_from_slice(&(strings.len() as u64).to_le_bytes());
        h[56..64].copy_from_slice(&((converted.len() / CONV) as u64).to_le_bytes());

        let dir = dest.parent().unwrap_or(Path::new("."));
        fs::create_dir_all(dir)?;
        let tmp = dir.join(format!(".idx.tmp.{}", std::process::id()));
        let mut f = std::io::BufWriter::new(fs::File::create(&tmp)?);
        f.write_all(&h)?;
        f.write_all(&nodes)?;
        f.write_all(&projects)?;
        f.write_all(&converted)?;
        f.write_all(&strings)?;
        f.into_inner()?.sync_all()?;
        fs::rename(&tmp, dest)?;
        Ok(())
    }
}

/// Read-only view of an index file.
pub struct Index {
    map: Mmap,
    n: u32,
    n_projects: u32,
    mtime_ns: u64,
    projects_off: usize,
    converted_off: usize,
    n_converted: usize,
    strings_off: usize,
}

#[derive(Clone, Copy, Debug)]
pub struct Node<'a> {
    rec: &'a [u8],
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}

fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

impl<'a> Node<'a> {
    pub fn parent(&self) -> u32 {
        u32_at(self.rec, 0)
    }
    pub fn first_child(&self) -> u32 {
        u32_at(self.rec, 4)
    }
    pub fn n_children(&self) -> u32 {
        u32_at(self.rec, 8)
    }
    pub fn kind(&self) -> Kind {
        Kind::from_u8(self.rec[18])
    }
    pub fn exec(&self) -> bool {
        self.rec[19] & F_EXEC != 0
    }
    pub fn readonly(&self) -> bool {
        self.rec[19] & F_READONLY != 0
    }
    pub fn is_converted(&self) -> bool {
        self.rec[19] & F_CONVERTED != 0
    }
    pub fn proj(&self) -> u32 {
        u32_at(self.rec, 20)
    }
    pub fn size(&self) -> u64 {
        u64_at(self.rec, 24)
    }
    pub fn oid(&self) -> [u8; 20] {
        self.rec[32..52].try_into().unwrap()
    }
}

impl Index {
    pub fn open(path: &Path) -> Result<Index> {
        let f = fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
        let map = unsafe { Mmap::map(&f)? };
        if map.len() < HEADER || &map[0..8] != MAGIC {
            bail!("{}: not an rfsd index", path.display());
        }
        let n = u64_at(&map, 8);
        let n_projects = u64_at(&map, 16);
        let mtime_ns = u64_at(&map, 24);
        let projects_off = u64_at(&map, 32) as usize;
        let strings_off = u64_at(&map, 40) as usize;
        let strings_len = u64_at(&map, 48) as usize;
        let n_converted = u64_at(&map, 56) as usize;
        let converted_off = projects_off + n_projects as usize * 8;
        if n == 0
            || n > u32::MAX as u64 / 2
            || HEADER + n as usize * NODE != projects_off
            || converted_off + n_converted * CONV != strings_off
            || strings_off + strings_len != map.len()
        {
            bail!("{}: corrupt index header", path.display());
        }
        Ok(Index {
            map,
            n: n as u32,
            n_projects: n_projects as u32,
            mtime_ns,
            projects_off,
            converted_off,
            n_converted,
            strings_off,
        })
    }

    pub fn len(&self) -> u32 {
        self.n
    }

    pub fn is_empty(&self) -> bool {
        false
    }

    pub fn mtime_ns(&self) -> u64 {
        self.mtime_ns
    }

    pub fn node(&self, i: u32) -> Node<'_> {
        let o = HEADER + i as usize * NODE;
        Node {
            rec: &self.map[o..o + NODE],
        }
    }

    fn string(&self, off: u32, len: u32) -> &[u8] {
        let o = self.strings_off + off as usize;
        &self.map[o..o + len as usize]
    }

    pub fn name(&self, i: u32) -> &OsStr {
        let r = self.node(i).rec;
        OsStr::from_bytes(self.string(u32_at(r, 12), u16::from_le_bytes([r[16], r[17]]) as u32))
    }

    pub fn link(&self, i: u32) -> &OsStr {
        let r = self.node(i).rec;
        OsStr::from_bytes(self.string(u32_at(r, 52), u32_at(r, 56)))
    }

    pub fn project(&self, p: u32) -> Option<&Path> {
        if p >= self.n_projects {
            return None;
        }
        let o = self.projects_off + p as usize * 8;
        let s = self.string(u32_at(&self.map, o), u32_at(&self.map, o + 4));
        Some(Path::new(OsStr::from_bytes(s)))
    }

    /// Checked-out content hash of a converted node.
    pub fn converted(&self, i: u32) -> Option<[u8; 32]> {
        if !self.node(i).is_converted() {
            return None;
        }
        let (mut lo, mut hi) = (0, self.n_converted);
        while lo < hi {
            let mid = (lo + hi) / 2;
            let o = self.converted_off + mid * CONV;
            match u32_at(&self.map, o).cmp(&i) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return Some(self.map[o + 4..o + CONV].try_into().unwrap()),
            }
        }
        None
    }

    pub fn n_projects(&self) -> u32 {
        self.n_projects
    }

    pub fn children(&self, i: u32) -> std::ops::Range<u32> {
        let n = self.node(i);
        if n.kind() != Kind::Dir {
            return 0..0;
        }
        n.first_child()..n.first_child() + n.n_children()
    }

    pub fn lookup(&self, dir: u32, name: &OsStr) -> Option<u32> {
        let r = self.children(dir);
        let (mut lo, mut hi) = (r.start, r.end);
        let want = name.as_bytes();
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            match self.name(mid).as_bytes().cmp(want) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return Some(mid),
            }
        }
        None
    }

    /// Relative path of node `i` ("" for the root).
    pub fn path(&self, mut i: u32) -> PathBuf {
        let mut parts = Vec::new();
        while i != 0 {
            parts.push(self.name(i));
            i = self.node(i).parent();
        }
        let mut p = PathBuf::new();
        for c in parts.iter().rev() {
            p.push(c);
        }
        p
    }

    pub fn resolve(&self, path: &Path) -> Option<u32> {
        let mut cur = 0;
        for c in path.iter() {
            cur = self.lookup(cur, c)?;
        }
        Some(cur)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(size: u64, b: u8) -> Entry {
        Entry {
            kind: Kind::File,
            exec: false,
            size,
            oid: [b; 20],
            proj: 0,
            link: Vec::new(),
            converted: None,
            readonly: false,
        }
    }

    #[test]
    fn build_and_read() {
        let t = tempfile::tempdir().unwrap();
        let mut b = Builder::new();
        let p = b.add_project("/g/a.git".into());
        assert_eq!(p, 0);
        b.insert(b"a/z.c", file(3, 1)).unwrap();
        b.insert(b"a/b/c.h", file(5, 2)).unwrap();
        b.insert(b"a/m", Entry::symlink(b"b/c.h")).unwrap();
        b.insert(b"top", file(1, 3)).unwrap();
        let mut conv = file(9, 5);
        conv.converted = Some([7; 32]);
        conv.readonly = true;
        b.insert(b"a/b/conv.bat", conv).unwrap();
        b.insert(b"a/b", Entry::dir()).unwrap(); // merges
        assert!(b.insert(b"top/x", file(1, 4)).is_err());
        let f = t.path().join("idx");
        b.write(&f, 42).unwrap();
        let i = Index::open(&f).unwrap();
        assert_eq!(i.mtime_ns(), 42);
        assert_eq!(i.project(0).unwrap(), Path::new("/g/a.git"));
        let a = i.lookup(0, OsStr::new("a")).unwrap();
        let names: Vec<_> = i.children(a).map(|c| i.name(c).to_owned()).collect();
        assert_eq!(names, ["b", "m", "z.c"]);
        let c = i.resolve(Path::new("a/b/c.h")).unwrap();
        assert_eq!(i.node(c).size(), 5);
        assert_eq!(i.node(c).oid(), [2; 20]);
        assert_eq!(i.path(c), Path::new("a/b/c.h"));
        let m = i.resolve(Path::new("a/m")).unwrap();
        assert_eq!(i.node(m).kind(), Kind::Symlink);
        assert_eq!(i.link(m), "b/c.h");
        assert!(i.resolve(Path::new("a/nope")).is_none());
        let cv = i.resolve(Path::new("a/b/conv.bat")).unwrap();
        assert_eq!(i.converted(cv), Some([7; 32]));
        assert!(i.node(cv).readonly() && !i.node(cv).exec());
        assert_eq!(i.converted(c), None);
        assert!(i.resolve(Path::new("top/x")).is_none());
    }
}
