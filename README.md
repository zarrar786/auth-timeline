# auth-timeline

A small Python tool that rebuilds a timeline of SSH and sudo events from a Linux auth log, and flags patterns that need review. It uses only the Python standard library.

## Usage

```bash
python3 auth_timeline.py sample/auth.log
```

This writes two files to `output/`:

- `timeline.csv`: one row per event, with the original log line kept in the `evidence` column.
- `summary.md`: flagged findings, each citing the log line numbers they come from.

Use `--threshold N` to change how many failed logins from one IP trigger a flag (default 3).

## Expected result on the sample

Running on `sample/auth.log` should parse 8 events. The summary should flag:

- 192.0.2.45 with 4 failed logins (lines 1-4).
- A successful login for `ubuntu` from the same IP on line 5, after 4 failed attempts.
- A sudo command run as root on line 6.

## Limitations

- Supports only the `sshd` and `sudo` message formats shown in the sample.
- Assumes the file is in chronological order and from one year. It does not handle year rollover or timezones.
- Flags patterns for review; it does not decide whether an incident happened.
- The sample data is synthetic and uses documentation IP addresses (RFC 5737).
