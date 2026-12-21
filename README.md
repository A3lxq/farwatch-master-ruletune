# Farwatch -- Rule Tune (Master tier)

![banner](banner.jpeg)

**Difficulty: Master tier.** Fifth box of **Farwatch** -- the first one
where you don't just read logs, you write detection logic. 10
independent tasks; for each, GET a small unlabeled sample to
calibrate, then POST a single regex. It's scored against a larger
hidden test set: it has to match every malicious line and zero benign
ones to pass.

Rule-matching is sandboxed: submitted patterns are capped in length
and evaluated with a hard timeout via the `regex` package's native
timeout support (not signals, which don't work safely under Flask's
threaded dev server) -- a catastrophic-backtracking submission fails
gracefully instead of hanging the box.

> See [`STORY.md`](STORY.md) for the case file.

## Running it

Built and provisioned per-team by
[ctf-orchestrator](https://github.com/A3lxq/CTF-orchestrator) (Docker
backend) -- pulled in as a git submodule under
`boxes-src/farwatch-master-ruletune/`.

```bash
docker build -t ctf-boxes/farwatch-master-ruletune:latest -f docker/Dockerfile .
docker run -d -e CTF_SECRET=<any-string> -p 5000:5000 \
    ctf-boxes/farwatch-master-ruletune:latest
```
Then visit `http://localhost:5000/`.

Also available as a standalone VM/OVA -- see [`vm/README.md`](vm/README.md).

## Flags

10 scoring flags, no decoys. `HLC{HMAC-SHA256(secret,
"farwatch-master-ruletune:<n>")[:10]}`. Live orchestrator injects a
fresh per-team `CTF_SECRET`; the VM/OVA uses one fixed secret in
`organizer/release-secret.txt` (gitignored) -- check with
`organizer/verify.py`.
