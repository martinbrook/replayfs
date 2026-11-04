# Progress slides

Plan (M0–M7) and where we are, with measured timings. Open
[`slides.html`](slides.html) in a browser; speaker notes are the `<aside>`
in each slide file.

- `deck.json`: title, slide order, fonts.
- `slides/<id>.html`: one slide each (fixed 1920×1080 canvas, inline styles).
- `slides.html`: generated, `python3 docs/progress/build.py`.

**Keep it current.** Whenever a milestone closes or a timing run lands, update
the slide files, rebuild `slides.html`, and commit in the same PR as the
result. Label every number as measured or target, and name the run it came from.
