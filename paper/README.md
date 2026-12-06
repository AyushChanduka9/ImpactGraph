# ImpactGraph IEEE conference paper

- `main.tex`: the paper (IEEEtran conference class). Compile it with pdfLaTeX, for example on Overleaf: upload the whole `paper/`
  folder and set `main.tex` as the main document. `figures/` must sit next to `main.tex`.
- `figures/`: the 11 generated figures (`fig_*.pdf` for vector graphics, `fig_*.png` as previews) plus dashboard screenshots
  (`shot_*.png`; the paper uses `shot_explorer_graph.png` and `shot_mitigation_charts.png`).
- `results/results.json`: every number quoted in the paper.

- `main.pdf`: the compiled paper (9 pages). It was built locally with Tectonic 0.17 (`tectonic -X compile main.tex`);
  Overleaf or any TeX Live pdfLaTeX gives the same result.

## Regenerating results and figures (from the repository root)
```
python paper/scripts/generate_results.py     # reruns all simulations, SBOM import and ML training (temporary dirs only)
python paper/scripts/make_figures.py         # redraws figures from results.json
node paper/scripts/screenshots.mjs http://localhost:5180   # needs the backend and Vite running
```
`generate_results.py` takes about 2 minutes (UNSW-NB15 training dominates) and never writes to `backend/data_store` or `backend/model_store`.
