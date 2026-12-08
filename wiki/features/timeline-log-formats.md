# Timeline log formats

[Loupe wiki](../README.md) › [FEATURES.md](../../FEATURES.md)

The log formats the [Timeline](timeline.md) reads: how Loupe recognises each one and the columns it gets.

A log is recognised by its content. Each format gets the same columns whoever wrote the log.

| Format | Recognised by | Columns |
|---|---|---|
| Apache / Nginx access log | A bracketed `[date timezone]` | The 7 fields of Common or the 9 of Combined |
| Syslog RFC 3164 | `<PRI>` and `Mon DD HH:MM:SS` | Timestamp, Severity, Facility, Host, Program, PID, Message |
| Syslog RFC 5424 | `<PRI>`, a version and an ISO 8601 time | 9 columns; the structured data is kept as written |
| Zeek | A `#separator` line | That log's own fields; labelled `Zeek (conn)`, `Zeek (dns)`, … |
| JSON Lines | `.jsonl` / `.ndjson`, or mostly one JSON object a line | The first record's keys; later keys go to `_extra` |
| AWS CloudTrail | `eventName` and `eventTime` keys, also in a `{"Records":[…]}` wrapper | CloudTrail's main fields; the histogram is coloured by `eventName` |
| CEF (ArcSight) | `CEF:0\|` or `CEF:1\|`, also behind a syslog header | 7 header fields, then the extension keys |
| LEEF (IBM QRadar) | `LEEF:1.0\|` or `LEEF:2.0\|`, also behind a syslog header | 5 header fields, then the extension keys |
| logfmt | Lines of `key=value` pairs | The first record's keys |
| W3C Extended: IIS, AWS ALB, ELB, CloudFront | A `#Fields:` line | The fields it declares, and a `Timestamp` made from `date` and `time` |
| Apache error log | `[Day Mon DD HH:MM:SS YYYY] [module:level]` | 8 columns, from Timestamp and Module to Message |
| Other access logs | A leading timestamp, then fields separated by spaces | `time`, `field_2`, …; named columns for a TLS access log |

- An RFC 3164 syslog line carries no year. Loupe takes it from the file's modified date.
