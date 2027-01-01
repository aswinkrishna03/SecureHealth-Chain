# Deprecated / Archived React Prototype

**Do NOT use this directory as the SecureHealth Chain application frontend.**

- **Canonical active frontend:** `backend/static/` (`index.html`, `portal.css`, `portal.js`, `workflows.js`, `utilities.css`), served directly by `backend/server.py` at `http://127.0.0.1:5000`.
- **Why this folder is retained:** `docs/PORTAL.md` uses `frontend/package.json` + `tailwindcss` CLI solely to regenerate `backend/static/utilities.css`:

```powershell
node frontend/node_modules/tailwindcss/lib/cli.js --content "./backend/static/index.html,./backend/static/workflows.js,./backend/static/portal.js" --minify -o backend/static/utilities.css
```

All active feature development, role-access controls, consent workflows, and security hardening live in `backend/static/`.
