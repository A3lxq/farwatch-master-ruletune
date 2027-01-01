# Live Walkthrough (verified 2027-01-01)

This is a real, as-performed walkthrough of every flag in this box,
written after actually building the Docker image via `docker build -f
docker/Dockerfile .`, running it with a test `CTF_SECRET`, and
submitting a real regex rule for each of the 10 detection tasks
against the live container -- each graded against a hidden test set
you never see directly, only its sample lines. No flag below was
read off disk as a shortcut -- each was obtained by submitting a
pattern to `/rule/<n>` and reading the `flag` field of the JSON
response once it reported an exact match.

## Before you start

Build and run the box, then pull each task's visible sample to see
the shape of the data (the hidden test set is never shown directly):

```bash
docker build -t ctf-boxes/farwatch-master-ruletune:latest -f docker/Dockerfile .
docker run -d -e CTF_SECRET=<any-string> -p 5000:5000 ctf-boxes/farwatch-master-ruletune:latest
curl -s http://localhost:5000/sample/1
```

Each rule is a `regex`-package pattern (not just stdlib `re` -- it
supports a real per-call timeout), submitted as form data:

```bash
curl -s -X POST http://localhost:5000/rule/<n> --data-urlencode "pattern=<your regex>"
```

A wrong submission reports `false positive(s)`/`false negative(s)`
counts against the hidden set, which is the intended detection-
engineering feedback loop -- tighten or loosen the rule and resubmit.
Every rule below passed on its first submission by writing directly
to the stated task description rather than overfitting to the sample
lines.

## Flag 1 -- ephemeral/suspicious 5-digit ports

Common service ports (3306, 8080, 443) are never exactly 5 digits in
this log; match a port value that is exactly 5 digits, not a prefix
of a longer number:

```
$ curl -s -X POST http://localhost:5000/rule/1 --data-urlencode 'pattern=dport=\d{5}(?!\d)'
{"correct":true,"detail":"exact match against the hidden test set","flag":"HLC{a00ac35b77}"}
```

## Flag 2 -- SQLi-shaped query string

```
$ curl -s -X POST http://localhost:5000/rule/2 --data-urlencode 'pattern=(?i)query=.*(%27|union)'
{"correct":true,"detail":"exact match against the hidden test set","flag":"HLC{7f8aade2fe}"}
```

## Flag 3 -- scanner/attack-tool User-Agent

```
$ curl -s -X POST http://localhost:5000/rule/3 --data-urlencode 'pattern=ua="[^"]*(sqlmap|nikto|nmap)'
{"correct":true,"detail":"exact match against the hidden test set","flag":"HLC{caffe0f1bf}"}
```

## Flag 4 -- admin logins outside 09-17

Business hours are 09 through 17 inclusive, so the outside-hours
range is 00-08 and 18-23:

```
$ curl -s -X POST http://localhost:5000/rule/4 --data-urlencode 'pattern=user=admin hour=(0[0-8]|1[89]|2[0-3])'
{"correct":true,"detail":"exact match against the hidden test set","flag":"HLC{eb52bc3aba}"}
```

## Flag 5 -- long Base64-style param values

```
$ curl -s -X POST http://localhost:5000/rule/5 --data-urlencode 'pattern=param=[A-Za-z0-9+/]{40,}={0,2}'
{"correct":true,"detail":"exact match against the hidden test set","flag":"HLC{8a2f45a664}"}
```

## Flag 6 -- 203.0.113.0/24 source

```
$ curl -s -X POST http://localhost:5000/rule/6 --data-urlencode 'pattern=ip=203\.0\.113\.\d{1,3}\b'
{"correct":true,"detail":"exact match against the hidden test set","flag":"HLC{e1b725628d}"}
```

## Flag 7 -- SSH auth with 5+ attempts

`attempts=` is either a single digit 5-9, or any two-or-more-digit
number (which is always >= 10, so always qualifies) -- this avoids
hardcoding a specific upper bound that the hidden set might exceed:

```
$ curl -s -X POST http://localhost:5000/rule/7 --data-urlencode 'pattern=event=sshauth attempts=([5-9]|\d{2,})\b'
{"correct":true,"detail":"exact match against the hidden test set","flag":"HLC{5243063907}"}
```

## Flag 8 -- executable-looking filenames

```
$ curl -s -X POST http://localhost:5000/rule/8 --data-urlencode 'pattern=name=\S*\.(exe|scr|bat|ps1)\b'
{"correct":true,"detail":"exact match against the hidden test set","flag":"HLC{e2afa8d6a8}"}
```

## Flag 9 -- both 203.0.113.0/24 AND an ephemeral port, same line

Two independent lookaheads so both conditions must hold on the same
line regardless of which field comes first:

```
$ curl -s -X POST http://localhost:5000/rule/9 --data-urlencode 'pattern=(?=.*ip=203\.0\.113\.)(?=.*dport=\d{5}(?!\d))'
{"correct":true,"detail":"exact match against the hidden test set","flag":"HLC{3dbb56843f}"}
```

## Flag 10 -- any of scanner UA, the /24 range, or an ephemeral port

A straight alternation of flags 3, 6, and 1's own sub-patterns:

```
$ curl -s -X POST http://localhost:5000/rule/10 --data-urlencode 'pattern=ua="[^"]*(sqlmap|nikto|nmap)|ip=203\.0\.113\.|dport=\d{5}(?!\d)'
{"correct":true,"detail":"exact match against the hidden test set","flag":"HLC{fdc3ff83bd}"}
```

All 10 flags obtained, each on the first submission. The common
thread across every task: write the pattern directly from the task's
stated criteria, not from pattern-matching the handful of visible
sample lines -- a rule tuned to the sample instead of the rule tends
to either miss hidden-set variations (false negatives) or catch
things it shouldn't (false positives), which is exactly the
too-broad/too-narrow tradeoff the STORY calls out.
