import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.lang.annotation.Annotation;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.lang.reflect.ParameterizedType;
import java.lang.reflect.Type;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Builds an OpenAPI 3.0.3 document from the compiled Spring MVC controllers of an exploded Spring Boot jar.
 *
 * Mapping rules are delegated to Spring itself (AnnotatedElementUtils, AntPathMatcher,
 * DefaultParameterNameDiscoverer) loaded from the application's own BOOT-INF/lib, so the result follows the
 * same rules the deployed application uses. Component-scan base packages and exclude filters are read from the
 * Start-Class.
 *
 * usage: java -cp <tool-dir> ExtractOas <exploded-boot-jar-dir> <start-class> <app-name> <out.json>
 */
public class ExtractOas {

    static ClassLoader cl;
    static Class<? extends Annotation> aRequestMapping, aController, aRequestParam, aPathVariable, aRequestBody,
        aRequestHeader, aCookieValue, aModelAttribute, aComponentScan, aSpringBootApplication, aRequestPart, aInitBinder;
    static Method findMerged, hasAnno;
    static Object pathMatcher, nameDiscoverer;
    static Method combine, getParamNames;
    static final String DEFAULT_NONE = "\n\t\t\n\t\t\n\n\t\t\t\t\n";
    static final List<String> warnings = new ArrayList<>();
    static final Map<String, Object> components = new TreeMap<>();

    public static void main(String[] args) throws Exception {
        File root = new File(args[0]);
        String startClass = args[1], app = args[2], out = args[3];

        List<URL> urls = new ArrayList<>();
        File classes = new File(root, "BOOT-INF/classes");
        urls.add(classes.toURI().toURL());
        File[] libs = new File(root, "BOOT-INF/lib").listFiles((d, n) -> n.endsWith(".jar"));
        Arrays.sort(libs);
        for (File f : libs) urls.add(f.toURI().toURL());
        cl = new URLClassLoader(urls.toArray(new URL[0]), ClassLoader.getSystemClassLoader().getParent());
        Thread.currentThread().setContextClassLoader(cl);

        aRequestMapping = anno("org.springframework.web.bind.annotation.RequestMapping");
        aController = anno("org.springframework.stereotype.Controller");
        aRequestParam = anno("org.springframework.web.bind.annotation.RequestParam");
        aPathVariable = anno("org.springframework.web.bind.annotation.PathVariable");
        aRequestBody = anno("org.springframework.web.bind.annotation.RequestBody");
        aRequestHeader = anno("org.springframework.web.bind.annotation.RequestHeader");
        aCookieValue = anno("org.springframework.web.bind.annotation.CookieValue");
        aModelAttribute = anno("org.springframework.web.bind.annotation.ModelAttribute");
        aRequestPart = anno("org.springframework.web.bind.annotation.RequestPart");
        aComponentScan = anno("org.springframework.context.annotation.ComponentScan");
        aInitBinder = anno("org.springframework.web.bind.annotation.InitBinder");
        aSpringBootApplication = anno("org.springframework.boot.autoconfigure.SpringBootApplication");

        Class<?> aeu = cl.loadClass("org.springframework.core.annotation.AnnotatedElementUtils");
        findMerged = aeu.getMethod("findMergedAnnotation", java.lang.reflect.AnnotatedElement.class, Class.class);
        hasAnno = aeu.getMethod("hasAnnotation", java.lang.reflect.AnnotatedElement.class, Class.class);
        Class<?> apm = cl.loadClass("org.springframework.util.AntPathMatcher");
        pathMatcher = apm.getConstructor().newInstance();
        combine = apm.getMethod("combine", String.class, String.class);
        Class<?> dpnd = cl.loadClass("org.springframework.core.DefaultParameterNameDiscoverer");
        nameDiscoverer = dpnd.getConstructor().newInstance();
        getParamNames = dpnd.getMethod("getParameterNames", Method.class);

        // component scan scope
        Class<?> main = cl.loadClass(startClass);
        List<String> bases = new ArrayList<>();
        List<Pattern> excludeRegex = new ArrayList<>();
        List<Class<?>> excludeTypes = new ArrayList<>();
        Annotation cs = (Annotation) findMerged.invoke(null, main, aComponentScan);
        if (cs != null) {
            for (String b : (String[]) attr(cs, "basePackages")) bases.add(b);
            for (Annotation f : (Annotation[]) attr(cs, "excludeFilters")) {
                String type = attr(f, "type").toString();
                for (String p : (String[]) attr(f, "pattern")) excludeRegex.add(Pattern.compile(p));
                if ("ASSIGNABLE_TYPE".equals(type) || "ANNOTATION".equals(type)) {
                    for (Class<?> c : (Class<?>[]) attr(f, "classes")) excludeTypes.add(c);
                }
            }
        }
        Annotation sba = (Annotation) findMerged.invoke(null, main, aSpringBootApplication);
        if (sba != null) for (String b : (String[]) attr(sba, "scanBasePackages")) bases.add(b);
        if (bases.isEmpty()) bases.add(main.getPackage().getName());

        // enumerate candidate classes: app classes + lib jars
        Map<String, String> classOrigin = new TreeMap<>();
        collectDir(classes, classes, classOrigin);
        for (File f : libs) collectJar(f, classOrigin);

        Map<String, Map<String, Object>> paths = new TreeMap<>();
        List<Map<String, Object>> excludedControllers = new ArrayList<>();
        Set<String> opIds = new LinkedHashSet<>();
        int controllerCount = 0;

        for (Map.Entry<String, String> e : classOrigin.entrySet()) {
            String cn = e.getKey();
            if (!inBase(cn, bases)) continue;
            Class<?> c;
            try {
                c = Class.forName(cn, false, cl);
            } catch (Throwable t) {
                continue;
            }
            if (c.isInterface() || Modifier.isAbstract(c.getModifiers()) || c.isAnnotation()) continue;
            boolean isController;
            try {
                isController = (Boolean) hasAnno.invoke(null, c, aController);
            } catch (Throwable t) {
                warnings.add("annotation read failed: " + cn + " " + t);
                continue;
            }
            if (!isController) continue;
            String excludedBy = excluded(c, excludeRegex, excludeTypes);
            if (excludedBy != null) {
                Map<String, Object> x = new LinkedHashMap<>();
                x.put("class", cn);
                x.put("origin", e.getValue());
                x.put("excludedBy", excludedBy);
                excludedControllers.add(x);
                continue;
            }
            controllerCount++;
            Annotation classMapping = (Annotation) findMerged.invoke(null, c, aRequestMapping);
            String[] classPaths = classMapping == null ? new String[0] : paths(classMapping);
            String[] classMethods = classMapping == null ? new String[0] : methods(classMapping);

            Map<String, Method> handlerMethods = new LinkedHashMap<>();
            for (Class<?> k = c; k != null && k != Object.class; k = k.getSuperclass()) {
                Method[] declared;
                try {
                    declared = k.getDeclaredMethods();
                } catch (Throwable t) {
                    warnings.add("method read failed: " + k.getName() + " " + t);
                    continue;
                }
                for (Method m : declared) {
                    if (m.isBridge() || m.isSynthetic()) continue;
                    String sig = m.getName() + Arrays.toString(m.getParameterTypes());
                    if (handlerMethods.containsKey(sig)) continue;
                    Annotation mm;
                    try {
                        mm = (Annotation) findMerged.invoke(null, m, aRequestMapping);
                    } catch (Throwable t) {
                        continue;
                    }
                    if (mm == null) continue;
                    handlerMethods.put(sig, m);
                }
            }

            for (Method m : handlerMethods.values()) {
                Annotation mm = (Annotation) findMerged.invoke(null, m, aRequestMapping);
                String[] mPaths = paths(mm);
                List<String> verbs = new ArrayList<>();
                for (String v : classMethods) verbs.add(v);
                for (String v : methods(mm)) if (!verbs.contains(v)) verbs.add(v);
                boolean anyMethod = verbs.isEmpty();
                if (anyMethod) verbs = Arrays.asList("GET", "POST", "PUT", "DELETE", "PATCH");

                String rawPattern = String.join("|", classPaths) + " + " + String.join("|", mPaths);
                for (String resolved : combinePaths(resolveAll(classPaths), resolveAll(mPaths))) {
                    Map<String, String> regexes = new LinkedHashMap<>();
                    String oasPath = toOasPath(resolved, regexes);
                    Map<String, Object> item = paths.computeIfAbsent(oasPath, k -> new TreeMap<>());
                    for (String verb : verbs) {
                        String key = verb.toLowerCase();
                        Map<String, Object> op = operation(c, m, mm, oasPath, regexes, opIds);
                        op.put("x-secuaudit-pattern", rawPattern);
                        if (rawPattern.contains("${")) op.put("x-secuaudit-placeholder-resolved", resolved);
                        if (anyMethod) op.put("x-secuaudit-any-method", true);
                        op.put("x-secuaudit-origin", e.getValue());
                        if (oasPath.contains("*")) op.put("x-secuaudit-wildcard", true);
                        if (item.containsKey(key)) {
                            warnings.add("duplicate mapping " + verb + " " + oasPath + " -> " + op.get("x-secuaudit-handler")
                                + " (kept " + ((Map<?, ?>) item.get(key)).get("x-secuaudit-handler") + ")");
                            continue;
                        }
                        item.put(key, op);
                    }
                }
            }
        }

        Map<String, Object> doc = new LinkedHashMap<>();
        doc.put("openapi", "3.0.3");
        Map<String, Object> info = new LinkedHashMap<>();
        info.put("title", app);
        info.put("version", "extracted");
        info.put("description", "Extracted from compiled Spring MVC controllers in the supplied Spring Boot jar. "
            + "x-secuaudit-* fields carry provenance; security status is merged separately.");
        doc.put("info", info);
        doc.put("paths", paths);
        Map<String, Object> comp = new LinkedHashMap<>();
        comp.put("schemas", components);
        doc.put("components", comp);
        Map<String, Object> meta = new LinkedHashMap<>();
        meta.put("startClass", startClass);
        meta.put("componentScanBasePackages", bases);
        List<String> ex = new ArrayList<>();
        for (Pattern p : excludeRegex) ex.add("REGEX " + p.pattern());
        for (Class<?> t : excludeTypes) ex.add("TYPE " + t.getName());
        meta.put("componentScanExcludes", ex);
        meta.put("controllerCount", controllerCount);
        meta.put("excludedControllers", excludedControllers);
        meta.put("warnings", warnings);
        doc.put("x-secuaudit-extraction", meta);

        try (OutputStreamWriter w = new OutputStreamWriter(new FileOutputStream(out), StandardCharsets.UTF_8)) {
            w.write(Json.write(doc));
        }
        System.out.println(app + ": controllers=" + controllerCount + " paths=" + paths.size()
            + " excluded=" + excludedControllers.size() + " warnings=" + warnings.size());
    }

    // ---- mapping helpers -------------------------------------------------------------------------------------

    static String[] paths(Annotation a) throws Exception {
        String[] p = (String[]) attr(a, "path");
        if (p.length == 0) p = (String[]) attr(a, "value");
        return p;
    }

    static String[] methods(Annotation a) throws Exception {
        Object[] m = (Object[]) attr(a, "method");
        String[] r = new String[m.length];
        for (int i = 0; i < m.length; i++) r[i] = m[i].toString();
        return r;
    }

    // Mirrors PatternsRequestCondition.combine + prependLeadingSlash (Spring 5.1).
    static List<String> combinePaths(String[] cls, String[] mth) throws Exception {
        List<String> out = new ArrayList<>();
        String[] c = cls.length == 0 ? new String[] {""} : cls;
        String[] m = mth.length == 0 ? new String[] {""} : mth;
        for (String a : c) {
            for (String b : m) {
                String r;
                if (!a.isEmpty() && !b.isEmpty()) r = (String) combine.invoke(pathMatcher, slash(a), slash(b));
                else if (!a.isEmpty()) r = slash(a);
                else if (!b.isEmpty()) r = slash(b);
                else r = "";
                out.add(r.isEmpty() ? "/" : r);
            }
        }
        return out;
    }

    static String slash(String p) {
        return (!p.isEmpty() && !p.startsWith("/")) ? "/" + p : p;
    }

    // Spring resolves ${...} in each pattern before combining (RequestMappingHandlerMapping).
    static String[] resolveAll(String[] in) {
        String[] r = new String[in.length];
        for (int i = 0; i < in.length; i++) r[i] = resolvePlaceholders(in[i]);
        return r;
    }

    static final Pattern PLACEHOLDER = Pattern.compile("\\$\\{([^}:]+)(?::([^}]*))?}");

    static String resolvePlaceholders(String p) {
        Matcher m = PLACEHOLDER.matcher(p);
        StringBuffer sb = new StringBuffer();
        while (m.find()) m.appendReplacement(sb, Matcher.quoteReplacement(m.group(2) != null ? m.group(2) : "{" + m.group(1) + "}"));
        m.appendTail(sb);
        return sb.toString();
    }

    static final Pattern URI_VAR = Pattern.compile("\\{([^}:]+)(?::((?:[^{}]|\\{[^{}]*})*))?}");

    static String toOasPath(String p, Map<String, String> regexes) {
        Matcher m = URI_VAR.matcher(p);
        StringBuffer sb = new StringBuffer();
        while (m.find()) {
            if (m.group(2) != null) regexes.put(m.group(1), m.group(2));
            m.appendReplacement(sb, Matcher.quoteReplacement("{" + m.group(1) + "}"));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    static Map<String, Object> operation(Class<?> c, Method m, Annotation mm, String oasPath, Map<String, String> regexes,
        Set<String> opIds) throws Exception {
        Map<String, Object> op = new LinkedHashMap<>();
        String base = c.getSimpleName() + "." + m.getName();
        String id = base;
        for (int i = 2; opIds.contains(id); i++) id = base + "_" + i;
        opIds.add(id);
        op.put("operationId", id);
        op.put("tags", Arrays.asList(c.getSimpleName()));
        op.put("x-secuaudit-handler", c.getName() + "#" + m.getName());
        if (m.getDeclaringClass() != c) op.put("x-secuaudit-inherited-from", m.getDeclaringClass().getName());
        String[] consumes = (String[]) attr(mm, "consumes");
        String[] produces = (String[]) attr(mm, "produces");
        String[] params = (String[]) attr(mm, "params");
        String[] headers = (String[]) attr(mm, "headers");
        if (consumes.length > 0) op.put("x-secuaudit-consumes", Arrays.asList(consumes));
        if (produces.length > 0) op.put("x-secuaudit-produces", Arrays.asList(produces));
        if (params.length > 0) op.put("x-secuaudit-params-condition", Arrays.asList(params));
        if (headers.length > 0) op.put("x-secuaudit-headers-condition", Arrays.asList(headers));

        String[] names = null;
        try {
            names = (String[]) getParamNames.invoke(nameDiscoverer, m);
        } catch (Throwable ignore) {
        }
        List<Map<String, Object>> parameters = new ArrayList<>();
        Set<String> pathVarsSeen = new LinkedHashSet<>();
        Annotation[][] pa = m.getParameterAnnotations();
        Type[] types = m.getGenericParameterTypes();
        Class<?>[] raw = m.getParameterTypes();
        Map<String, Object> multipartProps = new LinkedHashMap<>();
        for (int i = 0; i < raw.length; i++) {
            String pname = names != null && i < names.length ? names[i] : "arg" + i;
            Annotation rp = find(pa[i], aRequestParam), pv = find(pa[i], aPathVariable), rb = find(pa[i], aRequestBody),
                rh = find(pa[i], aRequestHeader), ck = find(pa[i], aCookieValue), ma = find(pa[i], aModelAttribute),
                rpart = find(pa[i], aRequestPart);
            if (rb != null) {
                Map<String, Object> body = new LinkedHashMap<>();
                body.put("required", attr(rb, "required"));
                Map<String, Object> content = new LinkedHashMap<>();
                Map<String, Object> media = new LinkedHashMap<>();
                media.put("schema", schema(types[i], raw[i], 0));
                content.put(consumes.length > 0 ? consumes[0] : "application/json", media);
                body.put("content", content);
                op.put("requestBody", body);
                continue;
            }
            if (isMultipart(raw[i]) || rpart != null) {
                String n = nameOf(rpart != null ? rpart : rp, pname);
                Map<String, Object> s = new LinkedHashMap<>();
                if (isMultipart(raw[i]) || isMultipartCollection(types[i])) {
                    s.put("type", "string");
                    s.put("format", "binary");
                } else {
                    s = schema(types[i], raw[i], 0);
                }
                multipartProps.put(n, s);
                continue;
            }
            String in = null, n = pname;
            boolean required = false;
            Object def = null;
            if (pv != null) {
                in = "path";
                n = nameOf(pv, pname);
                required = true;
                pathVarsSeen.add(n);
            } else if (rp != null) {
                in = "query";
                n = nameOf(rp, pname);
                required = (Boolean) attr(rp, "required");
                def = attr(rp, "defaultValue");
            } else if (rh != null) {
                in = "header";
                n = nameOf(rh, pname);
                required = (Boolean) attr(rh, "required");
                def = attr(rh, "defaultValue");
            } else if (ck != null) {
                in = "cookie";
                n = nameOf(ck, pname);
                required = (Boolean) attr(ck, "required");
                def = attr(ck, "defaultValue");
            } else if (isInfrastructure(raw[i])) {
                continue;
            } else if (isSimple(raw[i])) {
                in = "query"; // unannotated simple type -> @RequestParam(required=false)
            } else {
                // unannotated or @ModelAttribute complex type -> form/query fields bound by property name
                Map<String, Object> x = new LinkedHashMap<>();
                x.put("name", ma != null ? nameOf(ma, pname) : pname);
                x.put("javaType", raw[i].getName());
                Map<String, Object> s = schema(types[i], raw[i], 0);
                x.put("schema", s);
                @SuppressWarnings("unchecked")
                List<Object> mal = (List<Object>) op.computeIfAbsent("x-secuaudit-model-attributes", k -> new ArrayList<>());
                mal.add(x);
                continue;
            }
            if (def != null && DEFAULT_NONE.equals(def)) def = null;
            if (def != null) required = false;
            Map<String, Object> p = new LinkedHashMap<>();
            p.put("name", n);
            p.put("in", in);
            p.put("required", required);
            Map<String, Object> s = schema(types[i], raw[i], 0);
            if (def != null) {
                // Spring converts "" to null for enums/numbers, so "" is not a schema-valid default there.
                if ("".equals(def) && !"string".equals(s.get("type")) || ("".equals(def) && s.containsKey("enum"))) {
                    s.put("x-secuaudit-default-raw", def);
                } else {
                    s.put("default", def);
                }
            }
            if ("path".equals(in) && regexes.containsKey(n)) s.put("x-secuaudit-spring-regex", regexes.get(n));
            if (s.containsKey("enum") && hasInitBinder(c)) {
                // controller-scoped property editors may accept wire values other than the constant names
                s.put("x-secuaudit-enum-constants", s.remove("enum"));
                s.put("x-secuaudit-custom-binder", true);
            }
            p.put("schema", s);
            parameters.add(p);
        }
        // path variables present in the template but not bound to a parameter (still required by OAS)
        Matcher vm = Pattern.compile("\\{([^}]+)}").matcher(oasPath);
        while (vm.find()) {
            if (!pathVarsSeen.contains(vm.group(1))) {
                Map<String, Object> p = new LinkedHashMap<>();
                p.put("name", vm.group(1));
                p.put("in", "path");
                p.put("required", true);
                Map<String, Object> s = new LinkedHashMap<>();
                s.put("type", "string");
                p.put("schema", s);
                p.put("x-secuaudit-unbound", true);
                parameters.add(p);
            }
        }
        if (!multipartProps.isEmpty() && !op.containsKey("requestBody")) {
            Map<String, Object> obj = new LinkedHashMap<>();
            obj.put("type", "object");
            obj.put("properties", multipartProps);
            Map<String, Object> media = new LinkedHashMap<>();
            media.put("schema", obj);
            Map<String, Object> content = new LinkedHashMap<>();
            content.put("multipart/form-data", media);
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("content", content);
            op.put("requestBody", body);
        }
        if (!parameters.isEmpty()) op.put("parameters", parameters);
        Map<String, Object> responses = new LinkedHashMap<>();
        Map<String, Object> ok = new LinkedHashMap<>();
        ok.put("description", "handler return type " + m.getGenericReturnType().getTypeName());
        responses.put("default", ok);
        op.put("responses", responses);
        return op;
    }

    // ---- schema helpers --------------------------------------------------------------------------------------

    static Map<String, Object> schema(Type t, Class<?> raw, int depth) {
        Map<String, Object> s = new LinkedHashMap<>();
        if (raw == String.class || raw == char.class || raw == Character.class || raw == java.util.UUID.class) {
            s.put("type", "string");
        } else if (raw == int.class || raw == Integer.class || raw == short.class || raw == Short.class
            || raw == byte.class || raw == Byte.class) {
            s.put("type", "integer");
            s.put("format", "int32");
        } else if (raw == long.class || raw == Long.class || raw == java.math.BigInteger.class) {
            s.put("type", "integer");
            s.put("format", "int64");
        } else if (raw == double.class || raw == Double.class || raw == float.class || raw == Float.class
            || raw == java.math.BigDecimal.class) {
            s.put("type", "number");
        } else if (raw == boolean.class || raw == Boolean.class) {
            s.put("type", "boolean");
        } else if (raw.isEnum()) {
            s.put("type", "string");
            List<String> vals = new ArrayList<>();
            for (Object o : raw.getEnumConstants()) vals.add(o.toString());
            s.put("enum", vals);
        } else if (raw.getName().startsWith("java.time.") || java.util.Date.class.isAssignableFrom(raw)
            || java.util.Calendar.class.isAssignableFrom(raw)) {
            s.put("type", "string");
            s.put("x-java-type", raw.getName());
        } else if (raw.isArray()) {
            s.put("type", "array");
            s.put("items", schema(raw.getComponentType(), raw.getComponentType(), depth + 1));
        } else if (Collection.class.isAssignableFrom(raw)) {
            s.put("type", "array");
            Type item = typeArg(t, 0);
            s.put("items", item == null ? new LinkedHashMap<>() : schema(item, rawOf(item), depth + 1));
        } else if (Map.class.isAssignableFrom(raw)) {
            s.put("type", "object");
            s.put("additionalProperties", true);
        } else if (raw == Object.class || raw.getName().startsWith("java.") || raw.getName().startsWith("com.fasterxml")) {
            s.put("type", "object");
            s.put("x-java-type", raw.getName());
        } else {
            String name = raw.getName().replace('$', '.');
            if (!components.containsKey(name) && depth < 4) {
                components.put(name, new LinkedHashMap<>()); // placeholder against cycles
                Map<String, Object> obj = new LinkedHashMap<>();
                obj.put("type", "object");
                Map<String, Object> props = new TreeMap<>();
                for (Class<?> k = raw; k != null && k != Object.class; k = k.getSuperclass()) {
                    Field[] fields;
                    try {
                        fields = k.getDeclaredFields();
                    } catch (Throwable ex) {
                        break;
                    }
                    for (Field f : fields) {
                        if (Modifier.isStatic(f.getModifiers()) || f.isSynthetic()) continue;
                        if (props.containsKey(f.getName())) continue;
                        try {
                            props.put(f.getName(), schema(f.getGenericType(), f.getType(), depth + 1));
                        } catch (Throwable ex) {
                            Map<String, Object> u = new LinkedHashMap<>();
                            u.put("x-java-type", "unresolved");
                            props.put(f.getName(), u);
                        }
                    }
                }
                obj.put("properties", props);
                obj.put("x-java-type", raw.getName());
                components.put(name, obj);
            }
            if (components.containsKey(name)) {
                s.put("$ref", "#/components/schemas/" + name);
            } else {
                s.put("type", "object");
                s.put("x-java-type", raw.getName());
            }
        }
        return s;
    }

    static Type typeArg(Type t, int i) {
        if (t instanceof ParameterizedType) {
            Type[] a = ((ParameterizedType) t).getActualTypeArguments();
            if (a.length > i) return a[i];
        }
        return null;
    }

    static Class<?> rawOf(Type t) {
        if (t instanceof Class) return (Class<?>) t;
        if (t instanceof ParameterizedType) return (Class<?>) ((ParameterizedType) t).getRawType();
        return Object.class;
    }

    static boolean hasInitBinder(Class<?> c) {
        for (Class<?> k = c; k != null && k != Object.class; k = k.getSuperclass()) {
            try {
                for (Method m : k.getDeclaredMethods()) if (m.getAnnotation(aInitBinder) != null) return true;
            } catch (Throwable ignore) {
            }
        }
        return false;
    }

    static boolean isMultipart(Class<?> c) {
        return c.getName().equals("org.springframework.web.multipart.MultipartFile")
            || c.getName().equals("javax.servlet.http.Part")
            || (c.isArray() && isMultipart(c.getComponentType()));
    }

    static boolean isMultipartCollection(Type t) {
        Type a = typeArg(t, 0);
        return a != null && isMultipart(rawOf(a));
    }

    static boolean isSimple(Class<?> c) {
        return c.isPrimitive() || c.isEnum() || c == String.class || Number.class.isAssignableFrom(c)
            || c == Boolean.class || c == Character.class || c.getName().startsWith("java.time.")
            || java.util.Date.class.isAssignableFrom(c) || c == java.util.UUID.class
            || (c.isArray() && isSimple(c.getComponentType()));
    }

    static boolean isInfrastructure(Class<?> c) {
        String n = c.getName();
        return n.startsWith("javax.servlet.") || n.startsWith("org.springframework.ui.")
            || n.startsWith("org.springframework.validation.") || n.startsWith("org.springframework.web.context.request.")
            || n.startsWith("org.springframework.web.servlet.") || n.startsWith("org.springframework.http.HttpEntity")
            || n.startsWith("org.springframework.web.bind.support.") || n.equals("java.security.Principal")
            || n.equals("java.util.Locale") || n.startsWith("java.io.") || n.equals("org.springframework.http.HttpMethod")
            || n.equals("org.springframework.web.util.UriComponentsBuilder");
    }

    // ---- reflection helpers ----------------------------------------------------------------------------------

    @SuppressWarnings("unchecked")
    static Class<? extends Annotation> anno(String n) throws ClassNotFoundException {
        return (Class<? extends Annotation>) cl.loadClass(n);
    }

    static Object attr(Annotation a, String name) throws Exception {
        return a.annotationType().getMethod(name).invoke(a);
    }

    static Annotation find(Annotation[] arr, Class<? extends Annotation> t) {
        for (Annotation a : arr) if (a.annotationType() == t) return a;
        return null;
    }

    static String nameOf(Annotation a, String fallback) throws Exception {
        if (a == null) return fallback;
        String v = "";
        try {
            v = (String) attr(a, "name");
        } catch (NoSuchMethodException ignore) {
        }
        if (v.isEmpty()) v = (String) attr(a, "value");
        return v.isEmpty() ? fallback : v;
    }

    static boolean inBase(String cn, List<String> bases) {
        for (String b : bases) if (cn.equals(b) || cn.startsWith(b + ".")) return true;
        return false;
    }

    static String excluded(Class<?> c, List<Pattern> regex, List<Class<?>> types) {
        for (Pattern p : regex) if (p.matcher(c.getName()).matches()) return "REGEX " + p.pattern();
        for (Class<?> t : types) {
            if (t.isAnnotation()) continue;
            if (t.isAssignableFrom(c)) return "TYPE " + t.getName();
        }
        return null;
    }

    static void collectDir(File root, File dir, Map<String, String> out) {
        File[] fs = dir.listFiles();
        if (fs == null) return;
        for (File f : fs) {
            if (f.isDirectory()) collectDir(root, f, out);
            else if (f.getName().endsWith(".class") && !f.getName().contains("$")) {
                String rel = root.toURI().relativize(f.toURI()).getPath();
                out.putIfAbsent(rel.substring(0, rel.length() - 6).replace('/', '.'), "BOOT-INF/classes");
            }
        }
    }

    static void collectJar(File jar, Map<String, String> out) throws IOException {
        try (JarFile jf = new JarFile(jar)) {
            Enumeration<JarEntry> en = jf.entries();
            while (en.hasMoreElements()) {
                String n = en.nextElement().getName();
                if (n.endsWith(".class") && !n.contains("$") && !n.startsWith("META-INF/")) {
                    out.putIfAbsent(n.substring(0, n.length() - 6).replace('/', '.'), "BOOT-INF/lib/" + jar.getName());
                }
            }
        }
    }

    // ---- minimal JSON writer ---------------------------------------------------------------------------------

    static class Json {
        static String write(Object o) {
            StringBuilder sb = new StringBuilder();
            w(sb, o, 0);
            return sb.append('\n').toString();
        }

        static void w(StringBuilder sb, Object o, int ind) {
            if (o == null) sb.append("null");
            else if (o instanceof String) str(sb, (String) o);
            else if (o instanceof Boolean || o instanceof Number) sb.append(o);
            else if (o instanceof Map) {
                Map<?, ?> m = (Map<?, ?>) o;
                if (m.isEmpty()) {
                    sb.append("{}");
                    return;
                }
                sb.append("{\n");
                int i = 0;
                for (Map.Entry<?, ?> e : m.entrySet()) {
                    pad(sb, ind + 1);
                    str(sb, String.valueOf(e.getKey()));
                    sb.append(": ");
                    w(sb, e.getValue(), ind + 1);
                    if (++i < m.size()) sb.append(',');
                    sb.append('\n');
                }
                pad(sb, ind);
                sb.append('}');
            } else if (o instanceof Collection) {
                Collection<?> c = (Collection<?>) o;
                if (c.isEmpty()) {
                    sb.append("[]");
                    return;
                }
                sb.append("[\n");
                int i = 0;
                for (Object x : c) {
                    pad(sb, ind + 1);
                    w(sb, x, ind + 1);
                    if (++i < c.size()) sb.append(',');
                    sb.append('\n');
                }
                pad(sb, ind);
                sb.append(']');
            } else str(sb, o.toString());
        }

        static void pad(StringBuilder sb, int n) {
            for (int i = 0; i < n; i++) sb.append("  ");
        }

        static void str(StringBuilder sb, String s) {
            sb.append('"');
            for (char ch : s.toCharArray()) {
                switch (ch) {
                    case '"': sb.append("\\\""); break;
                    case '\\': sb.append("\\\\"); break;
                    case '\n': sb.append("\\n"); break;
                    case '\r': sb.append("\\r"); break;
                    case '\t': sb.append("\\t"); break;
                    default:
                        if (ch < 0x20) sb.append(String.format("\\u%04x", (int) ch));
                        else sb.append(ch);
                }
            }
            sb.append('"');
        }
    }
}
