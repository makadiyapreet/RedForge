"""
RedForge — GraphQL Introspection Module
Checks if GraphQL introspection is publicly exposed, revealing the entire API schema.
OWASP A01:2021 — Broken Access Control
"""

import json
from backend.core.plugin_loader import BaseModule


class GraphQLIntrospectionModule(BaseModule):
    MODULE_NAME = "graphql_introspection"
    MODULE_CATEGORY = "Broken Access Control"
    MODULE_DESCRIPTION = "Checks if GraphQL introspection is enabled, exposing the full API schema"
    OWASP_MAPPING = "A01:2021 Broken Access Control"
    DEFAULT_SEVERITY = "medium"

    GRAPHQL_PATHS = [
        "/graphql", "/graphql/", "/api/graphql", "/v1/graphql",
        "/v2/graphql", "/query", "/gql", "/graphiql",
    ]

    INTROSPECTION_QUERY = """
    {
      __schema {
        queryType { name }
        mutationType { name }
        types {
          name
          kind
          fields {
            name
            type { name kind }
          }
        }
      }
    }
    """

    async def run(self, target_url: str, config: dict | None = None) -> list[dict]:
        self.status = "running"
        self._log(f"Starting GraphQL introspection check against {target_url}")

        base = target_url.rstrip("/")
        total = len(self.GRAPHQL_PATHS)
        completed = 0
        found_endpoints = []

        for path in self.GRAPHQL_PATHS:
            url = f"{base}{path}"
            try:
                # Try POST with introspection query
                response = await self.request_engine.post(
                    url,
                    json={"query": self.INTROSPECTION_QUERY},
                    headers={"Content-Type": "application/json"},
                )

                if response and response.status_code == 200:
                    try:
                        data = response.json()
                        if data and ("data" in data or "__schema" in str(data)):
                            schema = data.get("data", {}).get("__schema", {})
                            types = schema.get("types", [])
                            user_types = [t for t in types if not t.get("name", "").startswith("__")]
                            mutations = schema.get("mutationType")

                            found_endpoints.append({
                                "path": path,
                                "url": url,
                                "total_types": len(types),
                                "user_types": len(user_types),
                                "has_mutations": mutations is not None,
                                "type_names": [t["name"] for t in user_types[:20]],
                                "mutation_type": mutations.get("name") if mutations else None,
                            })
                            self._log(f"GraphQL introspection ENABLED at {path} — {len(user_types)} types")
                    except (json.JSONDecodeError, AttributeError):
                        pass

                # Also try GET with query param
                response = await self.request_engine.get(
                    url, params={"query": "{__schema{queryType{name}}}"}
                )
                if response and response.status_code == 200:
                    try:
                        data = response.json()
                        if "data" in data and "__schema" in str(data):
                            if not any(e["path"] == path for e in found_endpoints):
                                found_endpoints.append({
                                    "path": path,
                                    "url": url,
                                    "total_types": 0,
                                    "user_types": 0,
                                    "has_mutations": False,
                                    "type_names": [],
                                    "note": "GET-based introspection",
                                })
                    except (json.JSONDecodeError, AttributeError):
                        pass

            except Exception:
                pass

            completed += 1
            self.update_progress(completed / total)

        # Generate findings
        if found_endpoints:
            for ep in found_endpoints:
                types_info = ""
                if ep["type_names"]:
                    types_info = "\n\nExposed types:\n" + "\n".join(
                        f"• `{t}`" for t in ep["type_names"][:15]
                    )
                    if len(ep["type_names"]) > 15:
                        types_info += f"\n... and {len(ep['type_names']) - 15} more"

                severity = "medium"
                if ep.get("has_mutations"):
                    severity = "high"

                self.add_finding(
                    title=f"GraphQL Introspection Enabled at {ep['path']}",
                    description=(
                        f"GraphQL introspection is enabled at `{ep['url']}`, exposing the "
                        f"complete API schema including {ep['user_types']} user-defined types"
                        f"{' and mutations' if ep['has_mutations'] else ''}.\n\n"
                        f"Attackers can use this to map the entire API, discover hidden "
                        f"queries/mutations, and craft targeted attacks."
                        f"{types_info}"
                    ),
                    severity=severity,
                    evidence={
                        "endpoint": ep["url"],
                        "types_count": ep["user_types"],
                        "has_mutations": ep["has_mutations"],
                        "exposed_types": ep["type_names"],
                    },
                    remediation=(
                        "Disable GraphQL introspection in production:\n"
                        "• Apollo Server: introspection: false\n"
                        "• Django Graphene: GRAPHENE = {'MIDDLEWARE': [DisableIntrospectionMiddleware]}\n"
                        "• Express graphql-yoga: maskedErrors: true"
                    ),
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                )

        self.status = "completed"
        self.update_progress(1.0)
        self._log(f"GraphQL introspection check complete — {len(self.findings)} findings")
        return self.findings
