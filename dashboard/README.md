# Dashboard (web console)

A dependency-free single-page app (HTML + CSS + vanilla JS, hand-drawn SVG charts)
served by FastAPI at `/`. There is no build step.

| File | Role |
|---|---|
| `static/index.html` | Shell: sidebar navigation, top bar, analyst name |
| `static/styles.css` | Dark SOC theme; colour roles validated for colour-blind safety |
| `static/charts.js` | Bar, stacked-column and segment charts with hover tooltips |
| `static/app.js` | Router and pages: Overview, Live detection, Alerts, Incidents (+ AI analyst), Model & evaluation, Reports, Audit log |

All values coming from the API are HTML-escaped before rendering, so content from
uploaded CSV files cannot inject markup or scripts.
