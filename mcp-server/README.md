# MCP facade (optional)

This directory contains a separate MCP server and local job runner for the orchestration runtime. It is not required for the credential-free Python audit/self-test path. Inspect the implementation and its requirements before enabling it. Configure only authorized local project roots and tools. Do not publish runtime credentials, paths, or private task data.

The facade has its own test suite: `python3 -m unittest discover -s mcp-server/tests -q`. Run it in an isolated environment with its documented dependencies. A unit-test pass does not establish a live connection or authorize host access.
