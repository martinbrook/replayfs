package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"time"

	re "github.com/bazelbuild/remote-apis/build/bazel/remote/execution/v2"
	bs "google.golang.org/genproto/googleapis/bytestream"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func must(err error) { if err != nil { fmt.Println("FAIL:", err); os.Exit(1) } }

func dg(b []byte) *re.Digest { h := sha256.Sum256(b); return &re.Digest{Hash: hex.EncodeToString(h[:]), SizeBytes: int64(len(b))} }

func main() {
	addr := os.Args[1]
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(16<<20)))
	must(err)
	caps, err := re.NewCapabilitiesClient(conn).GetCapabilities(ctx, &re.GetCapabilitiesRequest{})
	must(err)
	fmt.Printf("capabilities: digest=%v ac_update=%v exec=%v\n", caps.CacheCapabilities.DigestFunctions, caps.CacheCapabilities.ActionCacheUpdateCapabilities, caps.ExecutionCapabilities)

	if len(os.Args) > 3 {
		r, err := re.NewActionCacheClient(conn).GetActionResult(ctx, &re.GetActionResultRequest{ActionDigest: &re.Digest{Hash: os.Args[2], SizeBytes: func() int64 { var n int64; fmt.Sscan(os.Args[3], &n); return n }()}})
		_ = r
		fmt.Println("lookup:", err)
		return
	}
	cas := re.NewContentAddressableStorageClient(conn)
	small := make([]byte, 4096); rand.Read(small)
	sd := dg(small)
	fm, err := cas.FindMissingBlobs(ctx, &re.FindMissingBlobsRequest{BlobDigests: []*re.Digest{sd}})
	must(err); fmt.Println("FindMissing before upload:", len(fm.MissingBlobDigests))
	_, err = cas.BatchUpdateBlobs(ctx, &re.BatchUpdateBlobsRequest{Requests: []*re.BatchUpdateBlobsRequest_Request{{Digest: sd, Data: small}}})
	must(err)
	br, err := cas.BatchReadBlobs(ctx, &re.BatchReadBlobsRequest{Digests: []*re.Digest{sd}})
	must(err)
	fmt.Println("BatchRead 4KiB match:", string(br.Responses[0].Data) == string(small))

	// 64 MiB via ByteStream (exercises chunked streaming)
	big := make([]byte, 64<<20); rand.Read(big)
	bd := dg(big)
	bsc := bs.NewByteStreamClient(conn)
	w, err := bsc.Write(ctx); must(err)
	res := fmt.Sprintf("uploads/%s/blobs/%s/%d", "6f1e2b1a-0000-4000-8000-000000000001", bd.Hash, bd.SizeBytes)
	t0 := time.Now()
	for off := 0; off < len(big); off += 1 << 20 {
		end := off + 1<<20
		req := &bs.WriteRequest{WriteOffset: int64(off), Data: big[off:end], FinishWrite: end == len(big)}
		if off == 0 { req.ResourceName = res }
		must(w.Send(req))
	}
	wr, err := w.CloseAndRecv(); must(err)
	up := time.Since(t0)
	t0 = time.Now()
	r, err := bsc.Read(ctx, &bs.ReadRequest{ResourceName: fmt.Sprintf("blobs/%s/%d", bd.Hash, bd.SizeBytes)}); must(err)
	var got []byte
	for { m, err := r.Recv(); if err == io.EOF { break }; must(err); got = append(got, m.Data...) }
	fmt.Printf("ByteStream 64MiB committed=%d match=%v up=%v down=%v\n", wr.CommittedSize, string(got) == string(big), up, time.Since(t0))

	ac := re.NewActionCacheClient(conn)
	act := []byte(fmt.Sprintf("replayfs-roundtrip-%d", time.Now().UnixNano()))
	ad := dg(act)
	_, err = ac.UpdateActionResult(ctx, &re.UpdateActionResultRequest{ActionDigest: ad, ActionResult: &re.ActionResult{
		OutputFiles: []*re.OutputFile{{Path: "out/small", Digest: sd}, {Path: "out/big", Digest: bd}}, ExitCode: 0}})
	must(err)
	got2, err := ac.GetActionResult(ctx, &re.GetActionResultRequest{ActionDigest: ad})
	must(err)
	fmt.Println("AC round trip outputs:", len(got2.OutputFiles), got2.OutputFiles[1].Digest.Hash == bd.Hash)
	fmt.Println("OK", sd.Hash, ad.Hash)
}
