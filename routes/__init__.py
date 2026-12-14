"""Route blueprints split out of app.py.

Each module defines a LegacyEndpointBlueprint ``bp``: URLs and endpoint names
are unchanged, so ``url_for("findings_list")`` keeps working.
"""


def register_blueprints(app) -> None:
    from routes import admin, api_v1, findings

    for module in (findings, admin, api_v1):
        app.register_blueprint(module.bp)
