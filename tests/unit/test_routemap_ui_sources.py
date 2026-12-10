"""Every hop source the Route Map engine can emit is one the tab can show.

The engine names a hop's source with the SOURCE_* constants in
routemap_engine.geo. Engine 0.8.0 added two (anycast, neighbours) that the tab
did not know: their markers fell back to grey, the tooltip wrote
``color:undefined``, and neither legend nor the Source help text named them.
So the list here is read from the engine, never written out, and a source added
by any later engine release fails this test until the tab knows it.
"""
import pathlib
import re

from routemap_engine import geo

STATIC = pathlib.Path(__file__).resolve().parents[2] / "app" / "static"
APP_JS = (STATIC / "app.js").read_text(encoding="utf-8")
INDEX = (STATIC / "index.html").read_text(encoding="utf-8")

# Sources that never put a marker on the map: a local hop is drawn as the
# origin, an unresolved one is listed under "Hops not drawn".
NOT_DRAWN = {geo.SOURCE_LOCAL, geo.SOURCE_UNRESOLVED}


def engine_sources() -> set[str]:
    found = {v for k, v in vars(geo).items() if k.startswith("SOURCE_") and isinstance(v, str)}
    assert {"hoiho", "site-code", "ip-db", "local", "unresolved"} <= found, found
    return found


def _js_block(name: str) -> str:
    match = re.search(rf"const {name} = (\{{.*?\}}|\[.*?\]);", APP_JS, re.S)
    assert match, f"{name} not found in app.js"
    return match.group(1)


def colour_keys() -> set[str]:
    return set(re.findall(r"'?([a-z][a-z-]*)'?\s*:\s*'#[0-9a-f]{6}'", _js_block("RM_SRC_COLOR")))


def legend_keys() -> set[str]:
    return set(re.findall(r"\[\s*'([a-z-]+)'\s*,", _js_block("RM_LEGEND")))


def help_keys() -> set[str]:
    start = INDEX.index("Source column:")
    para = INDEX[start:INDEX.index("</p>", start)]
    return set(re.findall(r'<span class="src-([a-z-]+)">\1</span>', para))


def test_every_engine_source_has_a_colour():
    missing = engine_sources() - colour_keys()
    assert not missing, f"RM_SRC_COLOR in app.js has no colour for {sorted(missing)}"


def test_every_engine_source_is_explained_in_the_source_help_text():
    missing = engine_sources() - help_keys()
    assert not missing, f"the Source column help in index.html does not explain {sorted(missing)}"


def test_every_source_that_draws_a_marker_is_in_the_legend():
    missing = (engine_sources() - NOT_DRAWN) - legend_keys()
    assert not missing, f"RM_LEGEND in app.js (map and PNG legend) lacks {sorted(missing)}"


def test_the_png_export_and_the_screen_legend_share_one_list():
    assert "RM_LEGEND.map" in APP_JS[APP_JS.index("function rmLegendHtml"):]
    export = APP_JS[APP_JS.index("const legend = svg.append('g');"):]
    assert "RM_LEGEND.map" in export[:800]


def test_the_tooltip_never_writes_an_undefined_colour():
    assert "color:${RM_SRC_COLOR[m.source]}" not in APP_JS
