# Deployment pilots

Two small, self-contained pilots that probe the two deployment questions the
main study measures only as a net effect on the detectors: *can* an own-host
attacker realise capability (i) by malforming requests, and *can* the
record-count monitor recommended in the discussion actually tell attacker-induced
silent loss apart from ordinary traffic variation.

Both pilots return **negative / bounding** results, and are included for
reproducibility and because they sharpen (rather than extend) the paper's claims.
They are not part of the 130,574-run main study and feed no main figure or table.

Each script is a single cell written for Google Colab, but the logic runs
anywhere with the stated tools. Running them needs no access to the four study
datasets except the TON_IoT normal-traffic flows already used by the main study.

## 1. Real-server field-blanking test

`realserver_field_blanking.py` (output: `realserver_field_blanking_results.txt`)

**Question.** The main study's capability (i) attacker empties an application-layer
field group of its *own* flows. The field value in a Zeek log can be emptied by
sending a request the analyser fails to parse. But does such a request still get
*acted on* by a real server? If strict servers reject exactly the requests that
blank the fields, the request-malformation route to capability (i) does not yield
a working silent-missingness attack.

**Method.** Seven crafted requests (normal, lowercase method, leading NUL, junk
pre-line, binary verb, HTTP/0.9, tab-separated) are sent on loopback to four
servers (nginx, Apache, BusyBox httpd, lighttpd) while Zeek 9.0.2 sniffs the
interface. For each request we record (a) whether the server returned the marker
file (request processed) and (b) the fields Zeek logged. Success criterion, fixed
in advance: **working silent attack = server returned the marker AND Zeek logged
empty `method` and `uri`.**

**Result (negative).** Across all four servers, every malformation that blanks
Zeek's `method`/`uri`/`host` is rejected (400/501); no request both blanked the
fields and was served. BusyBox is the most lenient (accepts a lowercase method,
fields intact) but still rejects the blanking ones. So on these four servers,
default configuration, static serving and this malformation set, the
request-malformation realisation of capability (i) does **not** produce a working
field-level silent-missingness attack. HTTP request smuggling / desync and bespoke
very-lenient stacks are untested.

**Tools.** nginx, Apache, BusyBox httpd, lighttpd; Zeek 9.0.2; tcpdump. The Colab
cell installs these; the verified pilot used nginx 1.24.0, Apache 2.4.58,
BusyBox 1.36.1, lighttpd 1.4.74, Ubuntu 24.04.

## 2. Silent-loss record-count monitor (TON_IoT)

`silent_loss_monitor_toniot.py`, with `silent_loss_monitor_diagnostic.py`

**Question.** The discussion recommends, as future work, a monitor that watches
per-source record counts per time window to catch silent log loss. Does the
obvious count-based form of it work on real IoT traffic?

**Method.** On TON_IoT normal flows: freeze a DNS/conn ratio floor on the
pre-attack period (2–4 April, first 7 h excluded as a capture warm-up artifact
identified by the diagnostic script), select the consecutive-window parameter K
by a stated 1 % false-alarm budget, then evaluate the frozen rule **once** on
normal traffic from 23 April onward — false-alarm rate and episodes, detection
rate and delay for an injected sustained loss, and a severity curve. The frozen
rule is not retuned after the evaluation; the diagnostic script documents why a
traffic guard was rejected (it masks genuine DNS absence and was tied to one
event).

**Result (negative / bounding).** The frozen rule (5-min windows, K=1, floor
0.0815, 0 % design false alarms) fails the 1 % budget on held-out normal traffic:
19.2 % of windows in alarm, 8.4 episodes/day. The largest natural false-alarm runs
fall in busy traffic, consistent with benign non-DNS bursts dragging the ratio
below the floor: the ratio cannot separate "DNS dropped" from "other traffic
surged". Detection is high (95 % of a 60-min 15 %-kept loss) but only over the
windows that are both naturally quiet of alarms and carry enough traffic to score,
so it is conditional and not quotable alone. Conclusion: a naive record-count /
ratio monitor is not a reliable silent-loss detector on real IoT traffic; reliable
detection needs record-level provenance (sequence numbers, per-source heartbeats,
signed record counts), stated as future work.

**Inputs.** The TON_IoT processed network flow CSVs already used by the main study
(`ts`, `type`, `dns_query` columns are enough). The script caches the normal flows
once; see its header for the expected Drive layout.
