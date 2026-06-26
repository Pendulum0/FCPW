#!/usr/bin/env python3
"""
VAULT // Streamlit password manager — whitescale cyberpunk edition.

ACCESS:  deploy to Streamlit, open the URL, enter your code. Done.

STORAGE (auto-detected):
  * If Supabase secrets are present  -> encrypted blob stored in Supabase (persists on cloud)
  * Else                             -> encrypted blob in vault_data.json (local/self-host)

SECURITY: One free-length code (letters+numbers, any length). Longer = safer.
  The encrypted blob is AES-class protected at rest, but on a HOSTED server the
  app holds your decrypted data in memory during your session. For maximum
  privacy, self-host / run locally. Strength against a leaked blob depends only
  on code length: ~8 chars = hours/days, ~12 chars = effectively uncrackable,
  a 4-5 word passphrase = same as 12+ and easy to recall.
"""

import os
import io
import csv
import json
import hmac
import time
import base64
import hashlib
import streamlit as st

DATA_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vault_data.json")
KDF_ITERS = 400_000
MAGIC = b"VAULTOK1"
VAULT_KEY = "main"  # row id when using Supabase


# ============================ CRYPTO ============================
def _b64e(b): return base64.b64encode(b).decode("ascii")
def _b64d(s): return base64.b64decode(s.encode("ascii"))


def derive_key(code, salt):
    return hashlib.pbkdf2_hmac("sha256", code.encode("utf-8"), salt, KDF_ITERS, dklen=32)


def _keystream(key, nonce, length):
    out = bytearray(); c = 0
    while len(out) < length:
        out += hmac.new(key, nonce + c.to_bytes(8, "big"), hashlib.sha256).digest(); c += 1
    return bytes(out[:length])


def encrypt(key, pt):
    nonce = os.urandom(16); ks = _keystream(key, nonce, len(pt))
    ct = bytes(a ^ b for a, b in zip(pt, ks))
    tag = hmac.new(key, nonce + ct, hashlib.sha256).digest()
    return {"n": _b64e(nonce), "c": _b64e(ct), "t": _b64e(tag)}


def decrypt(key, blob):
    nonce, ct, tag = _b64d(blob["n"]), _b64d(blob["c"]), _b64d(blob["t"])
    if not hmac.compare_digest(hmac.new(key, nonce + ct, hashlib.sha256).digest(), tag):
        raise ValueError("bad key or corrupted data")
    return bytes(a ^ b for a, b in zip(ct, _keystream(key, nonce, len(ct))))


# ============================ STORAGE BACKEND ============================
def _supabase():
    """Return a supabase client if secrets are configured, else None."""
    try:
        url = st.secrets["supabase"]["url"]
        key = st.secrets["supabase"]["key"]
    except Exception:
        return None
    try:
        from supabase import create_client
        return create_client(url, key)
    except Exception:
        return None


def load_raw():
    sb = _supabase()
    if sb:
        try:
            res = sb.table("vault").select("data").eq("id", VAULT_KEY).execute()
            if res.data:
                return json.loads(res.data[0]["data"])
            return None
        except Exception:
            return None
    if os.path.exists(DATA_FILE):
        with open(DATA_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    return None


def store_raw(raw):
    sb = _supabase()
    if sb:
        payload = {"id": VAULT_KEY, "data": json.dumps(raw)}
        try:
            sb.table("vault").upsert(payload).execute()
            return
        except Exception as e:
            st.error(f"Supabase write failed: {e}")
            return
    with open(DATA_FILE, "w", encoding="utf-8") as f:
        json.dump(raw, f, indent=2)


def vault_exists():
    return load_raw() is not None


def create_vault(code):
    salt = os.urandom(16); key = derive_key(code, salt)
    raw = {"version": 4, "salt": _b64e(salt),
           "verifier": encrypt(key, MAGIC),
           "payload": encrypt(key, json.dumps([]).encode("utf-8"))}
    store_raw(raw)
    return key


def unlock(code):
    raw = load_raw()
    if raw is None:
        return None
    key = derive_key(code, _b64d(raw["salt"]))
    try:
        if decrypt(key, raw["verifier"]) != MAGIC:
            return None
    except ValueError:
        return None
    entries = json.loads(decrypt(key, raw["payload"]).decode("utf-8"))
    return key, entries


def save_entries(key, entries):
    raw = load_raw()
    raw["payload"] = encrypt(key, json.dumps(entries).encode("utf-8"))
    store_raw(raw)


def change_code(old_key, new_code, entries):
    salt = os.urandom(16); key = derive_key(new_code, salt)
    raw = {"version": 4, "salt": _b64e(salt),
           "verifier": encrypt(key, MAGIC),
           "payload": encrypt(key, json.dumps(entries).encode("utf-8"))}
    store_raw(raw)
    return key


# ============================ EXPORTS ============================
def to_csv(entries):
    buf = io.StringIO(); w = csv.writer(buf)
    w.writerow(["name", "url", "username", "password"])
    for e in entries:
        w.writerow([e.get("name", ""), e.get("url", ""), e.get("username", ""), e.get("password", "")])
    return buf.getvalue()


def to_text(entries):
    groups = {}
    for e in entries:
        groups.setdefault(e.get("url") or e.get("name") or "(no label)", []).append(e)
    out = io.StringIO()
    for url in sorted(groups):
        out.write("=== %s ===\n" % url)
        for e in groups[url]:
            out.write("  Name:     %s\n" % e.get("name", ""))
            out.write("  Username: %s\n" % e.get("username", ""))
            out.write("  Password: %s\n\n" % e.get("password", ""))
    return out.getvalue()


# ============================ THEME / CSS ============================
st.set_page_config(page_title="VAULT", page_icon="▣", layout="wide",
                   initial_sidebar_state="collapsed")

CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Orbitron:wght@500;700;900&family=Share+Tech+Mono&family=Inter:wght@400;500;600&display=swap');

/* ---- Opera GX "White Wolf" palette: dark charcoal + crisp white + icy accent ---- */
:root{
  --bg:#16181d; --panel:#1e2128; --ink:#f6f8fb; --muted:#9aa6b4;
  --line:#2c313b; --cyan:#e8eef5; --accent:#aebfd0; --mag:#ff5c7a;
  --grid:rgba(255,255,255,.035);
}
.stApp{
  background:
    linear-gradient(var(--grid) 1px, transparent 1px) 0 0/26px 26px,
    linear-gradient(90deg, var(--grid) 1px, transparent 1px) 0 0/26px 26px,
    radial-gradient(1200px 600px at 80% -10%, rgba(174,191,208,.10), transparent 60%),
    radial-gradient(900px 500px at -10% 110%, rgba(255,255,255,.04), transparent 60%),
    var(--bg);
  color:var(--ink);
  font-family:'Inter',sans-serif;
}
#MainMenu,header,footer{visibility:hidden;}
.block-container{padding-top:2.2rem;max-width:1080px;}

.v-brand{
  font-family:'Orbitron',sans-serif;font-weight:900;letter-spacing:.18em;
  font-size:2.4rem;line-height:1;
  background:linear-gradient(90deg,#ffffff,var(--accent));
  -webkit-background-clip:text;background-clip:text;-webkit-text-fill-color:transparent;
}
.v-sub{font-family:'Share Tech Mono',monospace;color:var(--muted);
  letter-spacing:.25em;font-size:.72rem;text-transform:uppercase;margin-top:.35rem;}
.v-tag{display:inline-block;font-family:'Share Tech Mono',monospace;font-size:.66rem;
  letter-spacing:.18em;color:var(--accent);border:1px solid var(--line);
  padding:.18rem .5rem;border-radius:4px;background:var(--panel);text-transform:uppercase;}

div[data-testid="stForm"], .v-card{
  background:var(--panel);border:1px solid var(--line);border-radius:14px;
  box-shadow:0 1px 0 rgba(255,255,255,.04) inset, 0 10px 30px -18px rgba(0,0,0,.6);
}
.v-card{padding:1rem 1.15rem;margin-bottom:.7rem;position:relative;overflow:hidden;}
.v-card::before{content:"";position:absolute;left:0;top:0;bottom:0;width:3px;
  background:linear-gradient(180deg,#ffffff,var(--accent));opacity:.9;}
.v-name{font-family:'Orbitron',sans-serif;font-weight:700;font-size:1.02rem;letter-spacing:.04em;}
.v-url{font-family:'Share Tech Mono',monospace;color:var(--muted);font-size:.78rem;}
.v-field{font-family:'Share Tech Mono',monospace;font-size:.86rem;}
.v-lab{font-family:'Share Tech Mono',monospace;font-size:.62rem;letter-spacing:.2em;
  text-transform:uppercase;color:var(--muted);}

.stTextInput input, .stTextInput input:focus{
  font-family:'Share Tech Mono',monospace !important;background:#15171c !important;
  border:1px solid var(--line) !important;border-radius:8px !important;color:var(--ink) !important;}
.stTextInput input::placeholder{color:#5d6878 !important;}
.stTextInput input:focus{box-shadow:0 0 0 3px rgba(174,191,208,.18) !important;
  border-color:var(--accent) !important;}

.stButton>button, .stDownloadButton>button{
  font-family:'Share Tech Mono',monospace !important;letter-spacing:.08em;
  border-radius:8px !important;border:1px solid var(--line) !important;
  background:#1a1d23 !important;color:var(--ink) !important;transition:.15s;}
.stButton>button:hover, .stDownloadButton>button:hover{
  border-color:var(--accent) !important;color:#ffffff !important;
  box-shadow:0 0 0 3px rgba(174,191,208,.14) !important;transform:translateY(-1px);}
button[kind="primary"]{
  background:linear-gradient(90deg,#f6f8fb,#cdd8e4) !important;color:#14171c !important;
  border:1px solid #ffffff !important;font-weight:600 !important;}
button[kind="primary"]:hover{box-shadow:0 0 18px -4px rgba(255,255,255,.5) !important;color:#000 !important;}

.v-strength{font-family:'Share Tech Mono',monospace;font-size:.72rem;letter-spacing:.06em;}
hr{border-color:var(--line);}
.stExpander{border:1px solid var(--line) !important;border-radius:10px !important;background:var(--panel);}
</style>
"""
st.markdown(CSS, unsafe_allow_html=True)


def header():
    backend = "SUPABASE" if _supabase() else "LOCAL FILE"
    st.markdown(
        f"<div style='display:flex;align-items:flex-end;justify-content:space-between'>"
        f"<div><div class='v-brand'>▣ VAULT</div>"
        f"<div class='v-sub'>encrypted credential store</div></div>"
        f"<div class='v-tag'>store: {backend}</div></div>",
        unsafe_allow_html=True)
    st.markdown("<hr>", unsafe_allow_html=True)


def strength_label(pw):
    n = len(pw)
    if n == 0: return ""
    if n < 8:  return f"<span class='v-strength' style='color:var(--mag)'>◆ {n} chars — WEAK, crackable fast</span>"
    if n < 12: return f"<span class='v-strength' style='color:#c98a00'>◆ {n} chars — OK, 12+ recommended</span>"
    return f"<span class='v-strength' style='color:var(--cyan)'>◆ {n} chars — STRONG</span>"


# ============================ STATE ============================
if "key" not in st.session_state:
    st.session_state.key = None
    st.session_state.entries = []
    st.session_state.reveal = {}
    st.session_state.editing = None


# ============================ LOCKED / SETUP ============================
if st.session_state.key is None:
    header()
    _, mid, _ = st.columns([1, 2, 1])
    with mid:
        if not vault_exists():
            st.markdown("<span class='v-tag'>initialize</span>", unsafe_allow_html=True)
            st.write("")
            with st.form("setup"):
                st.markdown("**Create your decryption code** — any length, letters + numbers. Longer is safer.")
                c1 = st.text_input("New code", type="password")
                c2 = st.text_input("Confirm code", type="password")
                if c1:
                    st.markdown(strength_label(c1), unsafe_allow_html=True)
                go = st.form_submit_button("◢ INITIALIZE VAULT", type="primary", use_container_width=True)
            if go:
                if not c1: st.error("Enter a code.")
                elif c1 != c2: st.error("Codes don't match.")
                else:
                    st.session_state.key = create_vault(c1)
                    st.session_state.entries = []
                    st.rerun()
        else:
            st.markdown("<span class='v-tag'>locked</span>", unsafe_allow_html=True)
            st.write("")
            with st.form("login"):
                st.markdown("**Enter decryption code**")
                code = st.text_input("Code", type="password", label_visibility="collapsed",
                                     placeholder="••••••••••••")
                go = st.form_submit_button("◢ UNLOCK", type="primary", use_container_width=True)
            if go:
                res = unlock(code)
                if res is None:
                    st.error("ACCESS DENIED — wrong code.")
                else:
                    st.session_state.key, st.session_state.entries = res
                    st.rerun()
    st.stop()


# ============================ UNLOCKED APP ============================
header()
entries = st.session_state.entries

bar = st.columns([3, 1, 1, 1])
with bar[0]:
    q = st.text_input("search", placeholder="⌕  search name / url / username",
                      label_visibility="collapsed").strip().lower()
with bar[1]:
    st.download_button("⬇ CSV", to_csv(entries), "passwords.csv", "text/csv",
                       use_container_width=True, disabled=not entries)
with bar[2]:
    st.download_button("⬇ TXT", to_text(entries), "passwords.txt", "text/plain",
                       use_container_width=True, disabled=not entries)
with bar[3]:
    if st.button("⊘ LOCK", use_container_width=True):
        st.session_state.key = None
        st.session_state.entries = []
        st.session_state.reveal = {}
        st.rerun()

# ---- add new ----
with st.expander("＋  ADD CREDENTIAL", expanded=not entries):
    with st.form("add", clear_on_submit=True):
        a, b = st.columns(2)
        name = a.text_input("Name / label")
        url = b.text_input("Domain / URL")
        c, d = st.columns(2)
        username = c.text_input("Username")
        password = d.text_input("Password")
        if st.form_submit_button("◢ ADD", type="primary"):
            if not password and not (url or name):
                st.warning("Need at least a name/url and a password.")
            else:
                u = url.strip()
                if u and not u.startswith(("http://", "https://")):
                    u = "https://" + u
                entries.append({"name": (name.strip() or u), "url": u,
                                "username": username.strip(), "password": password})
                save_entries(st.session_state.key, entries)
                st.session_state.entries = entries
                st.rerun()

st.markdown(f"<div class='v-lab' style='margin:.4rem 0 .8rem'>{len(entries)} ENTRIES // "
            f"{'filtered' if q else 'all'}</div>", unsafe_allow_html=True)

# ---- list ----
for i, e in enumerate(entries):
    hay = " ".join([e.get("name",""), e.get("url",""), e.get("username","")]).lower()
    if q and q not in hay:
        continue

    if st.session_state.editing == i:
        with st.container():
            st.markdown("<div class='v-card'>", unsafe_allow_html=True)
            with st.form(f"edit{i}"):
                a, b = st.columns(2)
                n = a.text_input("Name", e.get("name",""))
                u = b.text_input("URL", e.get("url",""))
                c, d = st.columns(2)
                us = c.text_input("Username", e.get("username",""))
                pw = d.text_input("Password", e.get("password",""))
                s1, s2 = st.columns(2)
                if s1.form_submit_button("◢ SAVE", type="primary", use_container_width=True):
                    uu = u.strip()
                    if uu and not uu.startswith(("http://","https://")): uu = "https://"+uu
                    entries[i] = {"name": (n.strip() or uu), "url": uu,
                                  "username": us.strip(), "password": pw}
                    save_entries(st.session_state.key, entries)
                    st.session_state.editing = None
                    st.rerun()
                if s2.form_submit_button("✕ CANCEL", use_container_width=True):
                    st.session_state.editing = None
                    st.rerun()
            st.markdown("</div>", unsafe_allow_html=True)
        continue

    revealed = st.session_state.reveal.get(i, False)
    pw_disp = e.get("password","") if revealed else "•" * max(8, len(e.get("password","")))
    st.markdown(
        f"<div class='v-card'>"
        f"<div class='v-name'>{e.get('name','') or '—'}</div>"
        f"<div class='v-url'>{e.get('url','') or '—'}</div>"
        f"<div style='margin-top:.5rem'>"
        f"<span class='v-lab'>user</span> &nbsp;<span class='v-field'>{e.get('username','') or '—'}</span><br>"
        f"<span class='v-lab'>pass</span> &nbsp;<span class='v-field'>{pw_disp or '—'}</span>"
        f"</div></div>", unsafe_allow_html=True)
    cc = st.columns([1,1,1,5])
    if cc[0].button(("◌ HIDE" if revealed else "◉ REVEAL"), key=f"rev{i}"):
        st.session_state.reveal[i] = not revealed
        st.rerun()
    if cc[1].button("✎ EDIT", key=f"ed{i}"):
        st.session_state.editing = i
        st.rerun()
    if cc[2].button("🗑 DELETE", key=f"del{i}"):
        entries.pop(i)
        save_entries(st.session_state.key, entries)
        st.session_state.entries = entries
        st.session_state.reveal = {}
        st.rerun()

# ---- footer tools ----
st.markdown("<hr>", unsafe_allow_html=True)
with st.expander("⚙ SETTINGS // change code & import help"):
    st.markdown("**Change decryption code**")
    with st.form("chg"):
        nc1 = st.text_input("New code", type="password")
        nc2 = st.text_input("Confirm new code", type="password")
        if nc1: st.markdown(strength_label(nc1), unsafe_allow_html=True)
        if st.form_submit_button("◢ UPDATE CODE", type="primary"):
            if not nc1 or nc1 != nc2:
                st.error("Codes empty or don't match.")
            else:
                st.session_state.key = change_code(st.session_state.key, nc1, entries)
                st.success("Code updated.")
    st.markdown("---")
    st.markdown(
        "**Import into browsers** (download CSV above first):\n"
        "- **Chrome:** `chrome://password-manager/passwords` → Settings → Import\n"
        "- **Opera GX:** password manager settings → Import (enable flag in `opera://flags` if hidden)\n"
        "- Delete the CSV after importing — it's plain text.")
