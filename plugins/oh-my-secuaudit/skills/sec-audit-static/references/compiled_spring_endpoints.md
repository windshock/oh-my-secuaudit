# Compiled Spring MVC endpoint inventory

Use this when a buildable Spring MVC service has an executable Spring Boot JAR. Source extractors remain the first pass; compiled mappings help resolve composed annotations, inherited handlers, component scan exclusions, and path variables that a source scan may miss.

```sh
python3 tools/scripts/extract_spring_boot_oas.py \
  /path/to/app.jar /path/to/endpoints.openapi.json \
  --app-name app-name --java-home /path/to/jdk \
  --source-commit <verified-source-commit>
```

The tool reads `Start-Class`, `BOOT-INF/classes`, and `BOOT-INF/lib` from the supplied JAR, compiles its Java extractor with the selected JDK, and writes OpenAPI JSON. It does not start the web service. `--java-home` is optional when a suitable `JAVA_HOME` or `java`/`javac` is already available. Provide `--source-commit` only after independently comparing the JAR with the audited source revision; the tool cannot infer that relationship. The output records the JAR name and SHA-256 plus extraction warnings in `x-secuaudit-extraction`.

Compare operations by HTTP method, path, and `x-secuaudit-handler` against the source inventory. Inspect `x-secuaudit-origin`, inherited handlers, wildcard paths, placeholders, component scan exclusions, and duplicate mapping warnings before resolving differences. An unconstrained Spring mapping expands to common HTTP verbs in the generated OpenAPI; `x-secuaudit-any-method` marks this approximation.

A compiled mapping establishes that the JAR contains a handler. It does not establish that this JAR is deployed, a gateway routes to it, a request reaches it, or an authorization rule allows it. Record those conclusions from deployment configuration and runtime evidence separately. If the JAR layout or framework APIs are unsupported, retain the source inventory and record the compiled comparison as unavailable; do not silently treat an empty output as complete coverage.
