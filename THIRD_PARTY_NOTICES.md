# Third-party notices

Kaskan includes the following third-party data and artwork. Their license texts are
served by the panel under `/licenses/` and `/flags/LICENSE.txt`.

| Component | Where | License |
| --- | --- | --- |
| [DB-IP IP-to-Country Lite](https://db-ip.com), edition 2026-11 | `backend/app/geoip.csv.gz` (backend image), built by `ops/build-geoip.py` | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), IP Geolocation by DB-IP |
| [flag-icons](https://github.com/lipis/flag-icons) | country flags, copied from the npm package into `/flags/` at build time (frontend image) | MIT, `/flags/LICENSE.txt` |
| [Simple Icons](https://simpleicons.org) | OS icon shapes in `frontend/src/osIcon.ts` | CC0 1.0, `/licenses/Simple-Icons-CC0.txt` |

Distribution logos are trademarks of their owners and are used only to identify the
operating system of a server.

npm and Python dependencies keep their own licenses inside the packages.
