# FormDrop

A form backend for static sites. Create a form, get an endpoint, paste the
embed snippet into any static page, and submissions land in your dashboard
(and are forwarded to your email once SMTP is configured).

- **Free**: 50 submissions per form per month.
- **Paid**: $9/month, unlimited. (Price stated; checkout not yet wired.)

## Stack

Python 3 standard library only (`http.server` + `sqlite3`). Zero
dependencies. State lives in a local SQLite file (`data.db`).

## Run

```sh
python3 app.py 8377   # http://127.0.0.1:8377
```

Environment:

- `PORT` - port to listen on (default 8377, or first CLI arg)
- `FORMDROP_BIND` - bind address (default 127.0.0.1)
- `FORMDROP_FREE_LIMIT` - free submissions per form per month (default 50)
- `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM` -
  optional SMTP forwarding; without them submissions are stored and
  marked `queued`

## Deploy

`render.yaml` is a Render blueprint: push this repo to GitHub, then in
Render choose New -> Blueprint and select the repo. Free-tier web
services spin down when idle and have an ephemeral filesystem, so
`data.db` resets on redeploy; acceptable for a market test only.
