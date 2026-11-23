# React SOC Control Room

This React component is mounted directly in the Streamlit application with the
Streamlit Components v2 API. Python supplies a bounded set of actual detection
results; the component returns investigation selections to the Python session.
It does not connect to a live alert stream or invent geographic telemetry.

The built files in `dist/` are included so the Streamlit app can run without
Node.js. Node.js 20.19+ is needed only when changing and rebuilding the React UI.

## Build the frontend

From this directory, run:

```powershell
pnpm install
pnpm run build
```

Then start the existing Python app from the project root:

```powershell
.\.venv\Scripts\python.exe -m streamlit run dashboard\app.py
```

For npm, `npm install` and `npm run build` work with the same `package.json`
scripts. The bundled `dist/` assets are used by the Python app, so Node.js is
not needed when you only run the dashboard.
