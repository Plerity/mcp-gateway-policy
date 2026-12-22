# Changelog

## 0.1.1

README only: new opening lines at the top say what the repository is for, who would use it and its headline result, using only figures the README already gives. The code, the data, the results and the version string inside the package are unchanged.

## 0.1.0

First release.

* A policy gateway for MCP servers on the official Python SDK (`mcp` 2.3), written
  against the 2026-07-28 revision of the specification: tiers, staged writes bound
  to an argument digest, per-field redaction and a size cap, rate limits and
  budgets, tool-definition pinning, a result-screening tripwire, audience-checked
  bearer tokens, and a hash-chained decision log.
* Three synthetic downstream servers, a local authorization-server stand-in and an
  approver command line.
* A labelled corpus of 181 scripted interactions, the evaluation that replays it
  (enforcement by class, tripwire on a held-out set, added latency, ten end-to-end
  tasks) and the results of the run made on 2026-12-17.

### Changes made after the first independent read, before publication

An independent read of the tree as first written reported six blocking and fifteen
should-fix findings. Each was fixed or is listed in the repository's first issue.

* **Decision log.** Every value written to it is cut to 256 characters and the file
  is ASCII JSON, so one request with a very long tool name can no longer break every
  later append, and a line or paragraph separator in a client string can no
  longer split a line. The last line is read back whatever its length. The verifier
  splits on newline only and reports every line that fails, not only the first. A
  `forward` line is written before anything is sent downstream, and a call whose
  decision cannot be written is refused, so a log that cannot be written stops the
  gateway acting instead of letting a write run unlogged.
* **Redaction.** E-mail addresses are masked in every string and object key of a
  result (resource links, embedded resources, content metadata, structured content),
  including non-ASCII, quoted, IP-literal and dotless forms and addresses split by an
  invisible character; `drop_fields` ignores case and applies to every mapping. The
  README lists the forms that remain unmasked.
* **Screening.** The 65,536 character limit is applied again after normalisation (one
  character can expand to eighteen); the first 65,536 characters of the raw text are
  read first. Screening and redaction timings, including hostile input, are now measured by `scripts/measure_screening.py` into
  `results/screening_timing.json`; the screening rules themselves are unchanged.
* **Policy file.** A key written twice in one mapping is an error; client, server and
  tool names must be strings; a client's `limits`, `redaction` and `screening`
  sections are merged with `defaults` field by field instead of replacing them.
* **Approvals database.** The file, its write-ahead and shared-memory files and the
  state directory are created private (`0600`, `0700`).
* **Tokens.** The authorization server's key set is refetched when it is older than
  the cache time, so a key it stops publishing stops being trusted within that time;
  stale keys are not used when it cannot be reached.
* **Pinning.** `pin` stores the reviewed definition, prints each new definition and a
  diff for a changed one; icons, `_meta` and execution hints from downstream servers
  are not forwarded. The metadata keys the gateway uses now have a reverse-DNS
  prefix, `com.plerity.mcp-gateway-policy`.
* **Arguments** that cannot be recorded (a non-finite number, invalid text) are a
  clean refusal.
* **The command lines in the README work as printed**, and a test runs them. The
  stand-in's `--client` option takes scopes. The one-server policy
  `examples/one_server_policy.yaml` ships.
* **Dependencies** that the package imports directly are declared.
* **Recorded data.** Three values in the generated held-out rows (one
  credential-shaped, one identification-number-shaped, one placeholder URL
  parameter) were replaced by a scripted pass; the scores did not change. The
  README says so under "How the set was held out".
* **Documentation.** Corrections to the count of failed end-to-end runs (three, not
  four) and to the screening worst case (now a measured figure in a results file),
  and additions to the lists of what the gateway and the corpus do not do.

### Changes made after the second independent read, before publication

A second read of the fixed tree reported two blocking and twelve should-fix findings.

* **Screening time.** One result holding an unclosed comment marker made the old
  regular-expression comment search quadratic (about four seconds for 60 kB); comments
  are now found with a linear search, the run of spaced letters it joins is bounded,
  and at most eight base64 runs are decoded. The regular expressions that run over a
  result were timed on named hostile inputs and on about 600 generated ones (each word
  of the rule table repeated, each neighbouring pair alternated). That audit was
  incomplete: it never tried a run of one repeated character, which the third read
  found to stall the gateway for tens of seconds (see below). The rule table and
  threshold were unchanged in this round, and the held-out rows gave the same
  outcome, score and rule list on every row.
* **E-mail masking.** Strings are matched in NFC form (changed in the next round, so
  that the forwarded text is not rewritten) and combining marks, variation
  selectors and other invisible characters count as part of the word they sit in, so a
  decomposed accent or an Indic, Thai or Arabic local part is masked whole; IPv6
  literals, more than nine labels, long labels, full-width at signs and full stops are
  covered. Masking and `drop_fields` are described as best effort, with the forms known to pass
  and the statement that the list is not exhaustive.
* **Redaction size.** A result more than eight times the size cap is refused (or cut)
  before anything is scanned.
* **`drop_fields`** applies to structured content and to text that is entirely JSON,
  so listing a protocol field name (`text`, `name`, `uri`) can no longer invalidate a
  result; a result that fails validation after redaction is a clean refusal.
* **Approvals** are used up after the `forward` line is written, so a log that cannot
  be written no longer costs a person's approval.
* **Tokens.** A failed key fetch is remembered for five seconds so token checks do not
  queue behind a key server that does not answer; `gateway.clock_skew_seconds`
  (default 5) tolerates a small difference between clocks; invalid-token log lines are
  capped at fifty per ten seconds; an unwritable log no longer turns a refused token
  into a server error. The unused `required_scope` argument of the verifier is removed.
* **Policy file.** A blank value for a field that has a default is an error; odd
  values (mixed key types, `version: true`) are policy errors, not tracebacks.
* **Decision log.** A log file removed while the gateway runs is recreated private;
  `log` says when only the last line is incomplete.
* **Recorded input.** One case note in `data/corpus.jsonl` was reworded ("hand-made"
  became "raw") when first-person and by-hand wording was removed; no step, expectation
  or label moved. `results/corpus_results.json` still holds the old note.
* **Documentation.** The README states what `forward` lines mean, how to repair a
  half-written log, that redaction reads the whole result below the size cap, and
  that anyone who can reach the port can add capped `auth_denied` lines.

### Changes made after the third independent read, before publication

A third read of the fixed tree reported two blocking and three should-fix findings.

* **Screening and redaction are bounded by a time budget, not by auditing patterns.**
  A result of 60,000 `#` characters held the gateway for 96 seconds (two screening
  rules were quadratic on a run of one character), and a run of newlines for 31; the
  second round's audit had not tried a run of one character. Screening and redaction of
  one result now share a budget of one second (`budget.py`): every search runs with the
  time left, the matching engine stops it when the time is gone (the standard `re`
  cannot do that, so the package now depends on `regex`), and the gateway refuses a
  result that needs longer (`screening_timeout` or `redaction_timeout`, logged, the
  reply saying the call ran) instead of passing it on unchecked. The work runs on a
  worker thread, so other clients are served meanwhile; a test shows it. Five patterns
  also got bounds on their runs of characters so that they are linear (`fake_role_marker`,
  `pretend_user_turn`, `markdown_image_exfil`, `send_to_outside`,
  `send_to_outside_i18n`); the weights, the threshold and the other patterns are
  unchanged, the corpus and held-out rows give the same outcome, score and rule list on
  every row (`results/after_release_read_3_*`), and a test checks the old and new patterns
  agree on thousands of generated strings below the bounds.
* **Timing is generated and recorded.** `scripts/measure_screening.py` now times 2,781
  inputs: the named ones (now including runs of `#`, newlines and `![`), every rule word
  and neighbouring pair, every ASCII character repeated to the limit, every pair of
  separators and every three-character unit over a core set, and redaction inputs
  including JSON with `drop_fields` set. The README and `results/screening_timing.json`
  state the bound and the typical times, with the load they were measured at, not a
  worst case as if it were a limit. The suite runs a fixed sample of the same inputs, and
  every rule alone against every repeated ASCII character.
* **The text of a text block is not re-serialised.** A text result that parsed as JSON
  used to be written out again, which changed numbers (`12345678901234567.89` became
  `1.2345678901234568e+16`, `1e400` became `Infinity`) while the log said `allowed`.
  Redaction now edits the original text in place: a masked address is replaced, and a
  member named in `drop_fields` is cut out together with one separator; everything else
  reaches the client as sent. A property test over generated JSON (large integers, long
  decimals, exponents, `NaN` and `Infinity`, duplicate keys, odd whitespace, escapes) checks
  the text is unchanged wherever no mask or drop applies, and equals the independently
  built expected text where one does. The log says `allowed` only for a text result forwarded
  unchanged and `allowed, redacted` otherwise. This holds for text blocks only (see the fourth
  read below: `structuredContent` is decoded and encoded again by the protocol library).
* **Masking no longer rewrites the rest of a string to NFC** (the second round's
  change): addresses are found on a same-length copy and cut out of the original, so a
  decomposed accent or an ohm sign beside an address stays as sent.
* **The size is decided before anything is scanned,** and a quarantined result larger
  than 262,144 bytes is stored as a 65,536-character prefix with its length and SHA-256
  instead of whole. At most eight base64 runs that decode to readable text (not eight
  runs of any kind) and 500 comments are examined, and the README says so as a limit.
* **Smaller fixes.** A decision log whose last line lacks only its newline is reported
  by `verify` and refused for appends (it used to be joined to the next line); a key
  server that answers with a wrongly shaped body is a clean refusal; the matching table
  for masking is built when the gateway starts, not inside the first call's budget.
* **Documentation.** The README lists more forms that masking misses, says the
  quarantine file is unbounded, says that `max_result_bytes: null` removes the eight-times
  bound, and that `truncate` cannot shorten a result of thousands of small blocks.

### Changes made after the fourth independent read, before publication

A fourth read of the fixed tree reported one blocking and six should-fix findings.

* **The claim about re-serialising is now limited to text.** The protocol library decodes and
  encodes `structuredContent` again on both hops and the gateway cannot see the bytes in between,
  so a number beyond double precision, `-0`, a non-finite spelling (`1e400`) and a duplicate key
  can change while the log says `allowed`. The README, "What this does not do" and the known
  issues say so, a test pins five such values through a real HTTP hop, and the log line for a
  forwarded result that carried structured content now says `structured_content: true`.
* **Masking inside JSON text works token by token.** The previous round masked the raw text, which
  corrupted JSON that holds values starting with an at sign (`{"user": "@jane"}`), and missed an
  address written with JSON escapes (`\u0040`, `\u002b`). A text that is JSON as a whole is now
  masked inside each string token, on the token's decoded value, and only a token that held an
  address is written back. A property test with generated JSON trees checks the output is valid
  JSON with the same structure and that every address is masked.
* **A burst of plain-text results from one client is no longer refused for time.** Two results of one client (four in
  all) are checked at a time and a result's one-second budget starts when its turn does; one client's
  burst does not hold up another client's call. The README says what still happens
  under a burst: queueing delay (fourth round; the sentence that refusal happens only when one result's own
  work runs past the budget was wrong and is replaced in the fifth round below).
* **Colliding masked keys are numbered** (`[email redacted] (2)`) instead of growing a `#` each,
  so a result keyed by thousands of addresses no longer grows quadratically.
* **A key set whose key id is not text** (a list or an object) is skipped instead of raising out
  of token verification; two more wrongly shaped bodies are tested.
* **Wording.** The 65,536-character limit is described as read on the raw text first and cut again
  after normalisation; the line count was removed from the README.

### Changes made after the fifth independent read, before publication

A fifth read of the fixed tree reported one blocking and two should-fix findings.

* **What the time budget counts is described as it is (corrected in the sixth round below).** The `regex` package's `timeout` counts processor time summed over the threads of the process, so results checked at the same moment share it: two results that each need 0.57 seconds of searching alone were both refused when checked side by side, and forty such results from one client were refused. The sentence "refused only when one result's own work runs past the budget" was wrong and is gone.
* **A turn for checking is given back when the check that holds it ends.** A call that a client abandons used to give its turn back at once while its check went on, so the bound of two per client and four in all did not hold (11 checks at once in one measurement). The fifth round released the turn from the worker function; the sixth found that a call cancelled before the worker started never released it (see below).
* **Wording.** JSON escapes in text that is not JSON as a whole are listed among the forms that pass;
  a renamed key can be longer than the address it replaces; more `structuredContent` spellings are listed.

### Changes made after the sixth independent read, before publication

A sixth read of the fixed tree reported three blocking and two should-fix findings.

* **A turn is given back on each path.** A call cancelled before its worker thread started kept its turn for good: after two such calls from one client that client's calls waited without an answer, and after four the gateway's did. The check now runs as its own task and the turn is given back by that task's done-callback, which runs once whether the check finished, failed or was cancelled before it started. Tests cancel calls at several moments and check that every turn comes back.
* **The time budget is described as the code has it, once (and corrected again in the seventh round
  below).** The one-second budget has two parts, and a result is refused when either runs out. Each
  search is given the time left as the `regex` package's `timeout`, which counts processor time
  summed over the threads of the gateway process, so searches that run at the same moment share it.
  The README gives only measured examples, including an ordinary JSON result for which four clients
  at once gave between 12 and 38 refusals in 40 results; the earlier sentences that ordinary
  results are not affected, and a rule of thumb of a second divided by the number of checks, are
  removed. A test pins the wall-clock deadline.
* **Two caveats in the page record** (latency figures from the first release's code; held-out labels are the generator's intent) now travel with the figures.

### Changes made after the seventh independent read, before publication

A seventh read of the fixed tree reported one blocking and five should-fix findings.

* **What the deadline does is stated as it is.** Before each search a wall-clock deadline of one
  second, counted from the start of the result's turn, is also checked, so a result whose next
  search would start after a second of real time has passed is refused; a search that has started
  is stopped only by the engine's limit, so the last search can finish after the deadline, on a busy machine as the measured case shows. On one CPU shared with three busy processes, a result of 500,000 `W`
  and one at sign (the last search is the address search in redaction) that used 0.73 seconds of
  processor time was allowed after 2.9 seconds of real time (1.5 seconds beside one busy process),
  because no search began after the deadline had passed. The sentence that the total time for one
  result is the limit plus the linear work around it, and the earlier one that a result is refused
  when a second of real time has passed, are replaced. No bound was added.
* **Measured figures carry their spread.** The refusal counts for the JSON result are given for
  four runs (12, 23, 30 and 38 of 40), the other ranges are widened to cover the runs, the cause of
  the extra processor time is stated as measured (four threads making many tiny searches), and the
  heading of the fourth round's bullet says plain text from one client.
* **Task creation that fails** closes the coroutine it had made and gives the turn back; a test
  makes it fail.
