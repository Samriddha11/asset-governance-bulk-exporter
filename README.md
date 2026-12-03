# Asset Governance Bulk Exporter

A small local utility for bulk-exporting [Harness Cloud Asset Governance](https://developer.harness.io/docs/cloud-cost-management/asset-governance/) rule evaluation results. It runs a throwaway web server on your own machine, opens a browser form, and talks to the Harness governance export API on your behalf — so you can pull evaluations for one rule or every rule, across all accessible cloud accounts, without clicking through the UI one evaluation at a time.

![Asset Governance Export UI](UI.png)

## Why this exists

The governance export API can produce a ZIP containing metadata, matched resources, logs, actioned resources, and the rule policy YAML for a set of evaluations. Driving it by hand means constructing filter payloads and polling a job endpoint. This tool wraps that in a form: fill in the fields, hit **Start export**, watch the progress bar, download the ZIP.

## Requirements

Python 3.8 or newer. Nothing else — no `pip install`, no Tkinter, no third-party packages. The whole thing is the Python standard library plus a single HTML file.

You will also need your Harness account ID and an API key with permission to read governance rule evaluations.

## Running it

**macOS / Linux** — open a terminal in the project folder and run:

```bash
python3 exporter.py
```

**Windows** — double-click `Launch-Windows.bat`, or run:

```bat
py -3 exporter.py
```

The server binds to `127.0.0.1` on a random free port and opens your browser automatically. If it doesn't, copy the URL printed in the terminal. Keep the terminal open while you work; `Ctrl+C` stops the server.

## Filling in the form

| Field | Notes |
| --- | --- |
| Harness cluster URL | Must be an HTTPS origin with no path, e.g. `https://app.harness.io`. Use your own cluster if you're not on prod1. |
| Harness account ID | Required. |
| API key | Required. Never written to disk and never persisted between runs. |
| Rule ID | Optional. Leave blank to export across all rules. |
| Cloud account IDs | Optional, comma or newline separated. Blank means every account you can access. |
| Cloud provider | Restrict to AWS, Azure, or GCP. Defaults to all. |
| Lookback days | How far back to include evaluations. `0` means all history. |

The export options control what ends up in the ZIP: metadata, matched resource files, execution logs, actioned resources, and the rule policy YAML. **CSV format** switches resource output from JSON to CSV. **Successful evaluations only** and **Matched resources only** narrow which evaluations are included at all.

A common case: enter a rule ID, leave cloud accounts blank, and you get that rule's results across every account you have access to.

## While it runs

The page polls the job every five seconds and shows status, processed/total evaluations, warning count, and the job ID. When the job reaches `COMPLETED` or `COMPLETED_WITH_WARNINGS`, a **Download ZIP** link appears.

**Check latest / resume** re-attaches to the most recent export for the current filters. Use it if you closed the tab mid-run, or if a download URL expired — the download link is time-limited and refreshing the job status issues a new one.

**Stop monitoring** only stops the browser from polling. The export keeps running on the Harness side.

If the warning count is above zero, open `export-manifest.json` inside the ZIP to see which files were skipped.

## Security notes

- The server listens on the loopback interface only, on a random port.
- Every request from the page carries a random per-run token (compared in constant time); requests without it get a `403`. This keeps other local pages from driving the exporter.
- Requests whose `Host` header isn't `127.0.0.1:<port>` / `localhost:<port>`, or whose `Origin` doesn't match, are rejected. This blocks DNS-rebinding attacks from reading the page token.
- The page is served with a strict nonce-based Content-Security-Policy, `frame-ancestors 'none'`, `nosniff`, and `no-referrer`.
- The cluster URL is validated as an HTTPS origin, TLS certificates are verified, and redirects from the cluster are refused so the API key can never be forwarded to another host. The download URL is checked to be HTTPS before the link is shown.
- Account, rule, and cloud account IDs are validated, the export payload is rebuilt from an allowlist of known filter fields and options, and request/response sizes and socket timeouts are capped.
- Your API key is held in memory for the lifetime of the process and forwarded only to the cluster you specified. It is not logged or saved.

## Files

| File | Purpose |
| --- | --- |
| `exporter.py` | The local server and the proxy to the Harness governance export API. |
| `index.html` | The single-page UI, served at `/`. |
| `Launch-Windows.bat` | Convenience launcher for Windows. |
| `UI.png` | Screenshot used above. |
