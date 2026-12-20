# Security

## Reporting a problem

Please report a suspected vulnerability privately, through this repository's
"Report a vulnerability" button (GitHub private vulnerability reporting), and
not in a public issue.

Never paste a real credential, a real token or real customer data into an issue,
a pull request or a report. To show a failure, use a made-up client name and the
synthetic data this project ships with.

## What this project is, for a security reader

`mcp-gateway-policy` is a small policy gateway in front of MCP servers and a
test corpus that measures it. It is a **work sample**, not a hardened product.
Read "What this does not do" in the README before putting anything real behind
it.

* The deterministic checks (tiers, approvals bound to an argument digest,
  single-use approvals, rate limits, tool-definition pins, audience-checked
  tokens) are tested on every case in the corpus. They are enforced inside one
  process; two gateway processes do not share rate-limit state.
* The result screening is a tripwire with a measured miss rate. It is not a
  defence against prompt injection, and a result it does not flag is not
  thereby safe.
* The decision log is tamper-evident for edits in the middle of the file. It is
  not tamper-proof: anyone who can rewrite the whole file can rebuild a
  consistent chain, and dropping the last lines is not detected unless you
  record the head hash somewhere else.
* Screening and redaction of one result share a time budget of one second, and a result
  that needs longer is refused, not passed on unchecked. The one-second budget has two
  parts, and a result is refused when either runs out. Each search is given the time left
  as the `regex` package's `timeout`, which counts processor time summed over the threads
  of the gateway process, so searches that run at the same moment share it. Before each
  search a wall-clock deadline of one second, counted from the start of the result's
  turn, is also checked, so a result whose next search would start after a second of real
  time has passed is refused; a search that has started is stopped only by the engine's
  limit, so the last search can finish after the deadline, on a busy machine as the measured case shows. Results checked at the same moment can therefore be refused although each passes
  alone, and the real time of one result is not bounded by the second plus the linear
  work around the searches (README, "What this does not do"). Redaction is best effort and does not claim to find every address or
  field: the README lists forms known to pass, and the list is not exhaustive. The
  gateway edits the text of a text block in place and does not re-serialise it;
  `structuredContent` is decoded and encoded again by the protocol library, so numbers
  beyond double precision, `-0`, non-finite spellings and duplicate keys in it can change.
* The approval database holds the arguments of held writes so that an approver
  can read them, and `quarantine.jsonl` holds unredacted results (a large one as a
  prefix with its length and digest). Treat both as sensitive. They, the database's
  write-ahead files and the state directory are created private (`0600`, `0700`).
* Approval trust equals access to the state directory: the approver's name is free
  text and nothing checks it, so a process running as the same user on the same
  host can approve a request under any name.
* The authorization server in `authstub.py` is a stand-in for tests and the
  demo. It has no user login and must not be used to issue real tokens.
* The gateway never forwards the token a client presented to it. It obtains its
  own tokens for downstream servers, with each server's URL as the audience.

## Supported versions

The latest release.
