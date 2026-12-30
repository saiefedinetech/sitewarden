# Sitewarden

Website security scanner, built with Python and FastAPI.

Sitewarden checks a website from the outside and explains what is wrong and how to fix it, in English, French, German, Spanish or Chinese.

**Live app:** https://sitewarden.onrender.com (free hosting, so the first visit can take about a minute)

Created by **Saiefedine Nefzi**: [LinkedIn](https://www.linkedin.com/in/saiefedine-nefzi-4678a1413/) · [GitHub](https://github.com/saiefedinetech)

![Sitewarden](docs/banner.png)

## See it work

![Scanning a demo shop](docs/demo.gif)

[Watch the 59-second test video](docs/sitewarden-live-test.mp4) or read the [test report](docs/live-test.md).

![Full scan result](docs/result.png)

## How to use it

1. Enter the website address and confirm that you own it or have permission to test it.
2. Choose **Quick scan** or **Full scan**, then **Start scan**.
3. For a full scan, publish the code shown on the page in a file or DNS record, then select **Check and start full scan**.
4. Read the report, change its language if you like, and choose **Save as PDF**.
5. Repair the problems and scan again.

## Run it locally

    python -m venv .venv
    source .venv/bin/activate        # Windows: .venv\Scripts\activate
    pip install -r requirements.txt
    uvicorn app.main:app --port 8000

Open http://localhost:8000

## Deploy on Render

1. Put the contents of this folder in a GitHub repository, with `render.yaml` at the top level.
2. In Render, choose New, then Blueprint, and select the repository.
3. Confirm. Render reads `render.yaml`, installs the app and creates `SECRET_KEY`.

Keep `SECRET_KEY` stable: changing it invalidates existing ownership codes.
Run one instance: scan limits are held in memory.

## Scan types

- **Quick:** HTTPS, certificate, TLS versions, SPF and DMARC (on your own domain), and the home page's headers, cookies, forms and scripts.
- **Full:** also looks for exposed secrets, backups, debug pages, open folders and unsafe data sharing.
  It runs only after the owner publishes a code in a file or DNS record.

The scanner reads only. It does not guess passwords, submit forms or exploit anything.
It does not find every weakness, and it does not replace a penetration test.

## Settings

| Variable | Purpose |
|---|---|
| `SECRET_KEY` | Signs ownership codes |
| `SCANS_PER_HOUR` | Limit per visitor and per website, default 20 |

## Test

    pip install pytest httpx2
    python -m pytest

To try the interface against a badly configured demo site (fake secrets), run each in its own terminal:

    python tests/demo_target.py 8081
    ALLOW_LOCAL_TARGETS=1 LOCAL_HTTP_PORT=8081 LOCAL_HTTPS_PORT=1 uvicorn app.main:app --port 8000

Then scan `localhost`. Local targets are always refused on Render.

## Add a language

Copy `static/i18n/en.json`, translate the values, then add the code to `LANGS` in `static/app.js` and the menu in `static/index.html`.

## Licence

Code: MIT, see [LICENSE](LICENSE). Familjen Grotesk font: its own free licence, in `static/fonts/LICENSE.txt`.
