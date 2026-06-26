# ▣ VAULT — Streamlit Password Manager

A hosted, encrypted password manager. Open the URL, enter your code, done.
Whitescale-cyberpunk UI. Add / edit / delete / reveal / search. Exports a
browser-importable CSV (Chrome + Opera GX) and a readable text file.

## Deploy to Streamlit Community Cloud (the "type a URL" way)
1. Push `app.py` + `requirements.txt` to a GitHub repo.
2. Go to share.streamlit.io → New app → pick the repo → main file `app.py`.
3. It builds and gives you a public URL like `yourvault.streamlit.app`.

### Add persistence with Supabase (REQUIRED on Community Cloud)
Community Cloud wipes local files on restart, so use Supabase for storage:
1. In Supabase, create a table:
   ```sql
   create table vault (id text primary key, data text);
   ```
2. In your Streamlit app → Settings → Secrets, paste:
   ```toml
   [supabase]
   url = "https://YOURPROJECT.supabase.co"
   key = "YOUR_ANON_OR_SERVICE_KEY"
   ```
The app auto-detects these secrets and stores the ENCRYPTED blob in Supabase.
Without secrets, it falls back to a local `vault_data.json` (good for self-host).

## Run locally / self-host (most private option)
```bash
pip install -r requirements.txt
streamlit run app.py
```
Opens at http://localhost:8501 . Storage = local `vault_data.json`.

## Security — read once
- ONE free-length code, letters + numbers. **Strength = length.**
  ~8 chars = hours/days to crack · ~12 chars = effectively uncrackable ·
  a 4–5 random-word passphrase = same as 12+, easy to remember.
- The stored blob is encrypted at rest (PBKDF2 + HMAC, 400k iterations).
- HOSTED TRADEOFF: on a public server the app decrypts in memory during your
  session, so the host technically sees plaintext while you're logged in.
  For sensitive logins, self-host or run locally instead.
- Delete exported CSV/TXT after importing — those are plain text.
