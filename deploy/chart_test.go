package deploy

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"go.yaml.in/yaml/v4"

	"example.com/gatehouse/internal/bridge"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/tlsid"
)

// The chart is rendered with the real Helm, which "make chart" fetches. A run of all tests has none and leaves these out.
const chart = "helm/gatehouse"

// needed are the values without which the chart refuses to work.
const needed = `
publicUrl: https://gatehouse.example.com
image: {repository: registry.example.com/gatehouse}
datanode: {image: {repository: registry.example.com/gatehouse-datanode}}
config:
  auth:
    issuers: [{name: Example, issuer: "https://login.example.com", client_id: gatehouse, client_secret: "file:/run/secrets/gatehouse/oidc"}]
    administrators: ["https://login.example.com group:admins"]
  http: {trusted_proxies: [198.51.100.0/24]}
  valkey: {addresses: ["valkey.example.com:6379"]}
secrets:
  databaseUrl: {name: db-app}
  migrateUrl: {name: db-migrate}
  retentionUrl: {name: db-retention}
  masterKeys: {name: master}
  files: [{file: oidc, name: oidc, key: secret}]
retention: {claim: audit}
networkPolicy:
  ingressFrom: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: ingress}}}]
  database: {to: [{ipBlock: {cidr: 198.51.100.7/32}}]}
  valkey: {to: [{ipBlock: {cidr: 198.51.100.8/32}}]}
`

// variants are the combinations that matter: every part on and off, every source of certificates, every optional object.
var variants = map[string]string{
	"as it comes":  ``,
	"cert-manager": `internalTLS: {mode: certManager}`,
	"their issuer": `internalTLS: {mode: certManager, certManager: {issuerRef: {name: internal, kind: ClusterIssuer}, namesAreReserved: true}}`,
	"own secrets":  `internalTLS: {mode: existingSecret, existingSecrets: {gateway: a, executor: b, datanode: c}}`,
	"no executor":  `executor: {enabled: false}`,
	"no datanode":  `datanode: {enabled: false}`,
	"only gateway": `{executor: {enabled: false}, datanode: {enabled: false}, migration: {enabled: false}, retention: {enabled: false}}`,
	"one of each":  `{gateway: {replicas: 1, autoscaling: {enabled: false}}, executor: {replicas: 1, autoscaling: {enabled: false}}}`,
	"no policies":  `networkPolicy: {enabled: false}`,
	"a bridge": `
bridgeImage: {repository: registry.example.com/gatehouse-bridge, digest: "sha256:` + zeros + `"}
bridges: {a: {image: "registry.example.com/a:1", command: [/a], token: {secret: a, key: token}}}
executor: {enabled: false}
datanode: {enabled: false}
`,
	"everything": `
image: {digest: "sha256:` + zeros + `"}
imagePullSecrets: [{name: login}]
secrets: {databaseListenUrl: {name: db-listen}, valkeyPassword: {name: valkey}}
trust: {database: {configMap: db-ca}, valkey: {configMap: valkey-ca}, configMap: trust}
config: {log_level: debug, telemetry: {otlp: "otel.example.com:4317"}, mcp: {max_body: 8388608}, audit: {retention: 2160h}, limits: {concurrent_total: 100000}}
gateway:
  autoscaling: {runningCalls: {enabled: true}}
  nodeSelector: {disk: fast}
  tolerations: [{key: dedicated, operator: Exists}]
  affinity: {nodeAffinity: {}}
  priorityClassName: high
  podLabels: {team: platform}
  podAnnotations: {note: "yes"}
executor:
  autoscaling: {placesTaken: {enabled: true}}
  slots: 30
  manifestKeys: ["k1:` + ones + `"]
  config: {timeout: 20s}
  runtimeClassName: gvisor
  podLabels: {team: platform}
  podAnnotations: {note: "yes"}
datanode:
  mounts: [{name: handbook, claim: share, readOnly: true, subPath: a/b}, {name: reports, claim: other}]
  config: {syncs: 8}
  podLabels: {team: platform}
  volume: {size: 1Ti, storageClassName: replicated}
bridgeImage: {repository: registry.example.com/gatehouse-bridge}
bridges:
  tickets:
    image: registry.example.com/tickets-mcp:1.4.2@sha256:` + zeros + `
    command: [/usr/local/bin/tickets-mcp, --read-only, "$(PRICE) $$ \"{{ .Values }}\"\n"]
    env: {TICKETS_URL: "https://tickets.example.com", PRICE: "$5: $(TICKETS_URL)", "NO": "1", "true": "2"}
    secretEnv: {TICKETS_TOKEN: {secret: "1", key: "null"}, TICKETS_KEY: {secret: tickets-api, key: key}}
    token: {secret: tickets-bridge, key: bearer}
    tls: {secret: tickets-tls}
    egress: [{to: [{ipBlock: {cidr: 198.51.100.10/32}}], ports: [{port: 443, protocol: TCP}]}]
    writable: [/data, /var/cache/tickets]
  wiki: {image: "registry.example.com/wiki-mcp:2", command: [wiki-mcp], token: {secret: wiki-bridge, key: token}}
networkPolicy: {monitoringFrom: [{podSelector: {matchLabels: {app: prometheus}}}], kubernetesApi: {to: [{ipBlock: {cidr: 198.51.100.9/32}}]}}
httpRoute: {enabled: true, parentRefs: [{name: public}], annotations: {a: b}}
ingress: {enabled: true, className: x, tlsSecret: public, annotations: {a: b}}
podMonitor: {enabled: true, labels: {release: prometheus}}
prometheusRule: {enabled: true, labels: {release: prometheus}}
dashboards: {enabled: true, annotations: {folder: Gatehouse}}
`,
}

const (
	zeros = "0000000000000000000000000000000000000000000000000000000000000000"
	ones  = "MTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTE=" // 32 bytes
)

type object struct {
	Kind     string
	Metadata struct {
		Name        string
		Namespace   string
		Labels      map[string]string
		Annotations map[string]string
	}
	Spec  map[string]any
	Data  map[string]string
	Rules []map[string]any
}

func (o object) String() string { return o.Kind + "/" + o.Metadata.Name }

// helmTemplate renders the chart with values, the later ones over the earlier ones.
func helmTemplate(t *testing.T, values ...string) (string, error) {
	t.Helper()
	return helmTemplateOf(t, chart, values...)
}

func helmTemplateOf(t *testing.T, chart string, values ...string) (string, error) {
	t.Helper()
	return helm(t, []string{"template", "gatehouse", chart, "--namespace", "somewhere", "--api-versions", "monitoring.coreos.com/v1"}, values...)
}

// helmNotes renders what the installation says at its end.
func helmNotes(t *testing.T, values ...string) string {
	t.Helper()
	text, err := helm(t, []string{"install", "gatehouse", chart, "--namespace", "somewhere", "--dry-run=client"}, values...)
	if err != nil {
		t.Fatal(err)
	}
	_, notes, ok := strings.Cut(text, "\nNOTES:\n")
	if !ok {
		t.Fatalf("there are no notes in %.2000s", text)
	}
	return notes
}

func helm(t *testing.T, args []string, values ...string) (string, error) {
	t.Helper()
	program := os.Getenv("HELM")
	if program == "" {
		t.Skip("HELM is not set to the path of Helm: use make chart")
	}
	dir := t.TempDir()
	for i, v := range values {
		f := filepath.Join(dir, strconv.Itoa(i))
		if err := os.WriteFile(f, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
		args = append(args, "--values", f)
	}
	cmd := exec.CommandContext(t.Context(), program, args...)
	cmd.Env = []string{"HOME=" + dir}
	var out, problems bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &problems
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%w: %s", err, problems.String())
	}
	return out.String(), nil
}

func render(t *testing.T, values ...string) []object {
	t.Helper()
	text, err := helmTemplate(t, append([]string{needed}, values...)...)
	if err != nil {
		t.Fatal(err)
	}
	return parse(t, text)
}

func parse(t *testing.T, text string) []object {
	t.Helper()
	var out []object
	comment := regexp.MustCompile(`(?m)^#.*\n?`)
	for part := range strings.SplitSeq(text, "\n---\n") {
		if strings.TrimSpace(comment.ReplaceAllString(part, "")) == "" {
			continue
		}
		var o object
		if err := yaml.Load([]byte(part), &o); err != nil { // it refuses a key that is there twice
			t.Fatalf("%v in\n%s", err, part)
		}
		if o.Kind != "" {
			out = append(out, o)
		}
	}
	if len(out) < 5 {
		t.Fatalf("only %d objects were rendered", len(out))
	}
	return out
}

// at walks through maps and lists. A part that is not there is nil.
func at(v any, path ...any) any {
	for _, p := range path {
		switch p := p.(type) {
		case string:
			m, _ := v.(map[string]any)
			v = m[p]
		case int:
			l, _ := v.([]any)
			if p >= len(l) {
				return nil
			}
			v = l[p]
		}
	}
	return v
}

func list(v any) []any { l, _ := v.([]any); return l }

// pods gives the pod templates by the name of their object.
func pods(objects []object) map[string]map[string]any {
	out := map[string]map[string]any{}
	for _, o := range objects {
		template := at(o.Spec, "template")
		if o.Kind == "CronJob" {
			template = at(o.Spec, "jobTemplate", "spec", "template")
		}
		if m, ok := template.(map[string]any); ok {
			out[o.String()] = m
		}
	}
	return out
}

func containers(pod map[string]any) []any {
	return slices.Concat(list(at(pod, "spec", "initContainers")), list(at(pod, "spec", "containers")))
}

// volumesOf says which kinds of volumes a pod may have. A directory of the node is none of them.
var volumesOf = []string{"configMap", "secret", "projected", "emptyDir", "persistentVolumeClaim"}

func TestChartIsHardened(t *testing.T) {
	for name, values := range variants {
		t.Run(name, func(t *testing.T) {
			objects := render(t, values)
			all := pods(objects)
			if len(all) == 0 {
				t.Fatal("there are no pods")
			}
			for where, pod := range all {
				for _, problem := range weaknesses(pod) {
					t.Errorf("%s: %s", where, problem)
				}
			}
			for _, o := range objects {
				switch o.Kind {
				case "Secret", "ClusterRole", "ClusterRoleBinding", "Namespace":
					t.Errorf("the chart makes %s", o)
				case "Role":
					for _, r := range o.Rules {
						create := slices.Equal(list(r["verbs"]), []any{"create"}) && strings.HasPrefix(o.Metadata.Annotations["helm.sh/hook"], "pre-install")
						if !slices.Equal(list(r["resources"]), []any{"secrets"}) || !create && (len(list(r["resourceNames"])) == 0 || !slices.Equal(list(r["verbs"]), []any{"get", "patch"})) {
							t.Errorf("%s may do %v", o, r)
						}
					}
				}
			}
		})
	}
}

// weaknesses lists what is less than the restricted Pod Security Standard and the promises of the threat model.
func weaknesses(pod map[string]any) (out []string) {
	spec := at(pod, "spec").(map[string]any)
	want := func(v, wanted any, what string) {
		if v != wanted {
			out = append(out, fmt.Sprintf("%s is %v, want %v", what, v, wanted))
		}
	}
	want(spec["automountServiceAccountToken"], false, "automountServiceAccountToken")
	want(spec["enableServiceLinks"], false, "enableServiceLinks")
	for _, k := range []string{"hostNetwork", "hostPID", "hostIPC", "shareProcessNamespace", "hostUsers"} {
		want(spec[k], nil, k)
	}
	want(at(spec, "securityContext", "runAsNonRoot"), true, "runAsNonRoot")
	want(at(spec, "securityContext", "runAsUser"), 65532, "runAsUser")
	want(at(spec, "securityContext", "runAsGroup"), 65532, "runAsGroup")
	want(at(spec, "securityContext", "seccompProfile", "type"), "RuntimeDefault", "seccompProfile")
	component := at(pod, "metadata", "labels", "app.kubernetes.io/component")
	token := ""
	for _, v := range list(spec["volumes"]) {
		for kind := range v.(map[string]any) {
			if kind != "name" && !slices.Contains(volumesOf, kind) {
				out = append(out, "it has a volume of the kind "+kind)
			}
		}
		for _, source := range list(at(v, "projected", "sources")) {
			if at(source, "serviceAccountToken") != nil {
				token = at(v, "name").(string)
			}
		}
	}
	if (token != "") != (component == "certificates") {
		out = append(out, fmt.Sprintf("a token of Kubernetes as a volume: %v", token != ""))
	}
	for _, c := range containers(pod) {
		name := at(c, "name").(string)
		security := func(k string) any { return at(c, "securityContext", k) }
		want(security("allowPrivilegeEscalation"), false, name+": allowPrivilegeEscalation")
		want(security("readOnlyRootFilesystem"), true, name+": readOnlyRootFilesystem")
		want(fmt.Sprint(security("capabilities")), "map[drop:[ALL]]", name+": capabilities")
		for _, k := range []string{"privileged", "runAsUser", "runAsNonRoot", "seccompProfile", "procMount", "appArmorProfile"} {
			want(security(k), nil, name+": "+k)
		}
		for _, kind := range []string{"requests", "limits"} {
			for _, k := range []string{"cpu", "memory"} {
				if at(c, "resources", kind, k) == nil {
					out = append(out, fmt.Sprintf("%s has no %s of %s", name, kind, k))
				}
			}
		}
		if image := at(c, "image").(string); !regexp.MustCompile(`(:[\w.-]+|@sha256:[0-9a-f]{64})$`).MatchString(image) || strings.HasSuffix(image, ":latest") {
			out = append(out, name+" runs "+image)
		}
		for _, m := range list(at(c, "volumeMounts")) {
			volume := at(m, "name").(string)
			writes := []string{"data", "tmp", "work", "export"}
			if at(m, "readOnly") != true && !slices.Contains(writes, volume) && volume != "mount-reports" && !strings.HasPrefix(volume, "writable-") {
				out = append(out, fmt.Sprintf("%s can write to %s", name, volume))
			}
			if volume == token && name != "load" && name != "save" {
				out = append(out, name+" sees the token of Kubernetes")
			}
			if at(m, "subPath") != nil && !strings.HasPrefix(volume, "mount-") {
				out = append(out, name+" would never see a change of "+volume)
			}
		}
	}
	return out
}

// Each part gets its own secrets and no others.
func TestChartKeepsSecretsApart(t *testing.T) {
	want := map[string][]string{
		"Deployment/gatehouse-gateway":        {"db-app", "db-listen", "gatehouse-gateway-tls", "master", "oidc", "valkey"},
		"Deployment/gatehouse-executor":       {"gatehouse-executor-tls"},
		"StatefulSet/gatehouse-datanode":      {"gatehouse-datanode-tls"},
		"Job/gatehouse-migrate":               {"db-migrate"},
		"Deployment/gatehouse-retention":      {"db-retention"},
		"CronJob/gatehouse-code-keys":         {"db-app", "master"},
		"Job/gatehouse-certificates-setup":    nil,
		"CronJob/gatehouse-certificates":      nil,
		"Deployment/gatehouse-bridge-tickets": {"1", "tickets-api", "tickets-bridge", "tickets-tls"},
		"Deployment/gatehouse-bridge-wiki":    {"wiki-bridge"},
	}
	got := map[string][]string{}
	for where, pod := range pods(render(t, variants["everything"])) {
		got[where] = nil
		for _, v := range list(at(pod, "spec", "volumes")) {
			if s, ok := at(v, "secret", "secretName").(string); ok {
				got[where] = append(got[where], s)
			}
			for _, source := range list(at(v, "projected", "sources")) {
				if s, ok := at(source, "secret", "name").(string); ok {
					got[where] = append(got[where], s)
				}
			}
		}
		slices.Sort(got[where])
		for _, c := range containers(pod) {
			if at(c, "envFrom") != nil {
				t.Errorf("%s takes its environment from somewhere", where)
			}
			for _, e := range list(at(c, "env")) {
				if at(e, "valueFrom", "secretKeyRef") != nil {
					t.Errorf("%s has a secret in its environment, which children inherit", where)
				}
			}
		}
	}
	if !maps.EqualFunc(got, want, slices.Equal) {
		t.Errorf("the parts have the secrets\n%v, want\n%v", got, want)
	}
}

// The names of other people's objects may look like numbers. Kubernetes takes them only as text.
func TestChartQuotesNames(t *testing.T) {
	names := []string{"1", "2027", "1e3", "null", "123", "0x1f", "true", "1.5", "1e5", "77"}
	objects := render(t, fmt.Sprintf(`
retention: {claim: %q}
internalTLS: {mode: existingSecret, existingSecrets: {gateway: %q, executor: %q, datanode: %q}}
gateway: {priorityClassName: %q}
executor: {runtimeClassName: %q, priorityClassName: %q}
datanode: {mounts: [{name: a, claim: %q}], volume: {storageClassName: %q}}
ingress: {enabled: true, className: %q}
`, names[0], names[1], names[2], names[3], names[4], names[5], names[6], names[7], names[8], names[9]))
	certificates := func(o object) any {
		for _, v := range list(at(o.Spec, "template", "spec", "volumes")) {
			if at(v, "name") == "certificates" {
				return at(v, "secret", "secretName")
			}
		}
		return nil
	}
	claims := func(o object) (out []any) {
		for _, v := range list(at(o.Spec, "template", "spec", "volumes")) {
			if c := at(v, "persistentVolumeClaim"); c != nil {
				out = append(out, at(c, "claimName"))
			}
		}
		return out
	}
	got := make([]any, len(names))
	for _, o := range objects {
		switch o.String() {
		case "Deployment/gatehouse-retention":
			got[0] = claims(o)[0]
		case "Deployment/gatehouse-gateway":
			got[1], got[4] = certificates(o), at(o.Spec, "template", "spec", "priorityClassName")
		case "Deployment/gatehouse-executor":
			got[2], got[5], got[6] = certificates(o), at(o.Spec, "template", "spec", "runtimeClassName"), at(o.Spec, "template", "spec", "priorityClassName")
		case "StatefulSet/gatehouse-datanode":
			got[3], got[7], got[8] = certificates(o), claims(o)[0], at(o.Spec, "volumeClaimTemplates", 0, "spec", "storageClassName")
		case "Ingress/gatehouse-gateway":
			got[9] = at(o.Spec, "ingressClassName")
		}
	}
	for i, want := range names {
		if got[i] != want {
			t.Errorf("%d: %T %v, want the text %q", i, got[i], got[i], want)
		}
	}
	text, err := helm(t, []string{"template", "gatehouse", chart, "--namespace", "2027"}, needed)
	if err != nil || strings.Count(text, `namespace: "2027"`) != 2 || strings.Contains(text, "namespace: 2027") {
		t.Errorf("the namespace is no text, %v", err)
	}
}

// The program has to accept what the chart writes for it, for every part.
func TestChartWritesConfigurations(t *testing.T) {
	secrets := t.TempDir()
	key := "k1:" + ones
	for name, text := range map[string]string{
		"database-url": "postgres://a:b@db.example.com/gatehouse", "database-listen-url": "postgres://a:b@db.example.com/gatehouse", "master-keys": key, "valkey-password": "x", "oidc": "x",
	} {
		if err := os.WriteFile(filepath.Join(secrets, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	load := func(t *testing.T, objects []object, part string) *config.Config {
		t.Helper()
		for _, o := range objects {
			if o.String() == "ConfigMap/gatehouse-"+part {
				f := filepath.Join(t.TempDir(), "gatehouse.yaml")
				if err := os.WriteFile(f, []byte(strings.ReplaceAll(o.Data["gatehouse.yaml"], "/run/secrets/gatehouse", secrets)), 0o600); err != nil {
					t.Fatal(err)
				}
				c, err := config.Load(f, nil)
				if err != nil {
					t.Fatalf("%s: %v\n%s", part, err, o.Data["gatehouse.yaml"])
				}
				return c
			}
		}
		return nil
	}
	for name, values := range variants {
		t.Run(name, func(t *testing.T) {
			objects := render(t, values)
			gateway, executor, datanode := load(t, objects, "gateway"), load(t, objects, "executor"), load(t, objects, "datanode")
			if gateway == nil || (executor == nil) != (gateway.Internal.ExecutorAddr == "") || (datanode == nil) != (gateway.Internal.DatanodeAddr == "") {
				t.Fatalf("the gateway does not know the others: %+v", gateway)
			}
			grace := gateway.ShutdownGrace
			for where, pod := range pods(objects) {
				if strings.Contains(where, "Job/") || where == "Deployment/gatehouse-retention" {
					continue // they serve nobody
				}
				grace := grace
				if strings.HasPrefix(where, "Deployment/gatehouse-bridge-") {
					grace = 5*time.Second + bridge.Grace // it waits for the network first
				}
				// The process ends calls after its grace time and needs up to 20 seconds more for the audit log, or for the end of the program behind a bridge.
				if seconds, _ := at(pod, "spec", "terminationGracePeriodSeconds").(int); time.Duration(seconds)*time.Second < grace+20*time.Second {
					t.Errorf("%s is killed after %d seconds, and its calls have %s", where, seconds, grace)
				}
			}
			if executor != nil {
				if executor.Telemetry.OTLP != "" {
					t.Error("the executor has the address of a collector and no way to it")
				}
				if executor.Executor.Slots != gateway.Executor.Slots || executor.Executor.Timeout != gateway.Executor.Timeout {
					t.Error("the gateway and the executor have different limits")
				}
				for where, pod := range pods(objects) {
					if where == "Deployment/gatehouse-executor" {
						memory, _ := strconv.ParseInt(strings.TrimSuffix(at(pod, "spec", "containers", 0, "resources", "limits", "memory").(string), "Mi"), 10, 64)
						if need := 256 + int64(executor.Executor.Slots)*(executor.Executor.MemoryBytes>>20+16); memory != need {
							t.Errorf("the executor has %d MiB and needs %d", memory, need)
						}
					}
				}
			}
			if name == "everything" {
				if gateway.MCP.MaxBody != 8<<20 || gateway.Limits.ConcurrentTotal != 100000 || gateway.LogLevel != "debug" || datanode.LogLevel != "debug" || executor.Executor.Timeout != 20*time.Second {
					t.Error("a setting did not arrive")
				}
				if len(datanode.Datanode.Mounts) != 2 || datanode.Datanode.Mounts["handbook"] != "/srv/handbook" || datanode.Datanode.Syncs != 8 {
					t.Errorf("the datanode has %+v", datanode.Datanode)
				}
			}
		})
	}
	// The text of the check names these, because a template cannot ask the program.
	if d := config.Default(); d.MCP.ConfirmWait != 25*time.Second || d.MCP.CallTimeout != time.Minute || d.Database.MaxConns != 20 {
		t.Error("the defaults of the program are others now: change templates/_check.tpl too")
	}
}

func TestChartRefusesMistakes(t *testing.T) {
	for name, c := range map[string]struct{ values, want string }{
		"no TLS":              {`publicUrl: http://gatehouse.example.com`, "publicUrl must be"},
		"a path":              {`publicUrl: https://example.com/gatehouse`, "publicUrl must be"},
		"no image":            {`image: {repository: ""}`, "image.repository must"},
		"unknown name":        {`gateway: {replica: 3}`, "replica"},
		"unknown part":        {`exekutor: {}`, "exekutor"},
		"a word as number":    {`gateway: {replicas: three}`, "/gateway/replicas"},
		"no database":         {`secrets: {databaseUrl: {name: ""}}`, "secrets.databaseUrl.name"},
		"no keys":             {`secrets: {masterKeys: {name: ""}}`, "secrets.masterKeys.name"},
		"a secret as value":   {`config: {auth: {issuers: [{name: Example, issuer: "https://login.example.com", client_id: a, client_secret: hunter2}]}}`, "A secret never belongs into values"},
		"no sign-in":          {`config: {auth: {issuers: []}}`, "config.auth.issuers"},
		"own database":        {`config: {database: {url: "postgres://a:b@c/d"}}`, "config.database.url is set by the chart"},
		"login of retention":  {`config: {database: {retention_url: x}}`, "which no gateway may know"},
		"own address":         {`config: {internal: {executor_addr: x}}`, "config.internal is set by the chart"},
		"keys by the way":     {`executor: {config: {manifest_keys: [x]}}`, "executor.manifestKeys"},
		"not a key":           {`executor: {manifestKeys: [hello]}`, "/executor/manifestKeys/0"},
		"alone together":      {`config: {valkey: {addresses: []}}`, "config.valkey.addresses is needed"},
		"too few places":      {`gateway: {databaseConnections: 100}`, "can need 252 connections"},
		"upside down":         {`gateway: {autoscaling: {minReplicas: 9}}`, "minReplicas must not be larger"},
		"long calls":          {`config: {mcp: {call_timeout: 5m}}`, "shutdown.graceSeconds must be more than 335"},
		"longer in parts":     {`config: {mcp: {call_timeout: 1m30s}}`, "shutdown.graceSeconds must be more than 125"},
		"no delay":            {`shutdown: {delaySeconds: 0}`, "/shutdown/delaySeconds"},
		"always renewed":      {`internalTLS: {job: {validityDays: 20}}`, "renewBeforeDays must be less"},
		"no secret for one":   {`internalTLS: {mode: existingSecret, existingSecrets: {gateway: a, executor: b}}`, "existingSecrets.datanode"},
		"an issuer of others": {`internalTLS: {mode: certManager, certManager: {issuerRef: {name: internal, kind: ClusterIssuer}}}`, ".gatehouse.internal/role/gateway from it is the gateway"},
		"another way":         {`internalTLS: {mode: none}`, "/internalTLS/mode"},
		"everybody is one":    {`{httpRoute: {enabled: true, parentRefs: [{name: a}]}, config: {http: {trusted_proxies: []}}}`, "config.http.trusted_proxies"},
		"a route to nowhere":  {`httpRoute: {enabled: true}`, "httpRoute.parentRefs"},
		"closed to all":       {`networkPolicy: {ingressFrom: []}`, "networkPolicy.ingressFrom"},
		"no way to the data":  {`networkPolicy: {database: {to: []}}`, "networkPolicy.database.to"},
		"two of a name":       {`datanode: {mounts: [{name: a, claim: b}, {name: a, claim: c}]}`, `the name "a" twice`},
		"out of the share":    {`datanode: {mounts: [{name: a, claim: b, subPath: x/../../y}]}`, "/datanode/mounts/0/subPath"},
		"memory by hand":      {`executor: {resources: {limits: {memory: 1Gi}}}`, "/executor/resources/limits"},
		"no limit":            {`gateway: {resources: {limits: {memory: null}}}`, "/gateway/resources/limits"},
		"not a digest":        {`image: {digest: "sha256:abc"}`, "/image/digest"},
		"labels of the chart": {`executor: {podLabels: {app.kubernetes.io/component: gateway}}`, "/executor/podLabels"},
		"no claim":            {`retention: {claim: ""}`, "retention.claim"},
		"a file twice":        {`secrets: {files: [{file: oidc, name: a, key: b}, {file: master-keys, name: a, key: b}]}`, `"master-keys", but a file of this name`},

		"a bridge from nowhere":    {`{bridgeImage: {repository: ""}, bridges: {a: {}}}`, "bridgeImage.repository must"},
		"a bridge without a guard": {aBridge(`token: null`), "Nobody may call a bridge without one"},
		"half a guard":             {aBridge(`token: {secret: a}`), "bridges.a.token must name a Secret and the key in it"},
		"a bridge to nothing":      {aBridge(`image: ""`), "bridges.a.image must name"},
		"any version":              {aBridge(`image: "registry.example.com:5000/a"`), "has neither a tag nor a digest"},
		"no program":               {aBridge(`command: []`), "bridges.a.command must be the program"},
		"a program as text":        {aBridge(`command: /a --b`), "/bridges/a/command"},
		"a number as text":         {aBridge(`env: {PORT: 8080}`), "/bridges/a/env/PORT"},
		"a name of a shell":        {aBridge(`env: {"A=B": x}`), "/bridges/a/env"},
		"a secret in the open":     {aBridge(`secretEnv: {KEY: hunter2}`), "/bridges/a/secretEnv/KEY"},
		"half a secret":            {aBridge(`secretEnv: {KEY: {secret: a}}`), "bridges.a.secretEnv.KEY must name a Secret and the key in it"},
		"a variable twice":         {aBridge(`{env: {KEY: x}, secretEnv: {KEY: {secret: a, key: b}}}`), "the variable KEY in env and in secretEnv"},
		"a variable of the bridge": {aBridge(`env: {GATEHOUSE_BRIDGE_X: x}`), "never gets GATEHOUSE_BRIDGE_X"},
		"writes to the bridge":     {aBridge(`writable: [/bridge]`), "bridges.a.writable has /bridge"},
		"writes to the secrets":    {aBridge(`writable: [/run/secrets]`), "bridges.a.writable has /run/secrets"},
		"writes to a place twice":  {aBridge(`writable: [/a, /a]`), "has a directory twice"},
		"writes to everything":     {aBridge(`writable: [/]`), "/bridges/a/writable/0"},
		"writes to the way up":     {aBridge(`writable: [/a/../run]`), "/bridges/a/writable/0"},
		"root":                     {aBridge(`podSecurityContext: {runAsUser: 0}`), "/bridges/a/podSecurityContext/runAsUser"},
		"root by another name":     {aBridge(`podSecurityContext: {runAsNonRoot: false}`), "/bridges/a/podSecurityContext"},
		"more rights":              {aBridge(`securityContext: {privileged: true}`), "/bridges/a/securityContext"},
		"a bridge without limits":  {aBridge(`resources: {requests: {cpu: 1, memory: 1Gi}}`), "/bridges/a/resources"},
		"a name in capitals":       {`bridges: {Tickets: {}}`, "Tickets"},
		"a long name":              {`bridges: {` + strings.Repeat("a", 47) + `: {}}`, "it can have 46 characters"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := helmTemplate(t, needed, c.values); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("want something about %q, got %v", c.want, err)
			}
		})
	}
	// Somebody who starts gets the whole list at once and not one line after the other.
	if _, err := helmTemplate(t); err == nil || strings.Count(err.Error(), "\n  - ") < 10 {
		t.Errorf("without values: %v", err)
	}
}

// aBridge gives the values of a bridge that is right but for this change. What the change sets to null is not there at all.
func aBridge(change string) string {
	var values, own map[string]any
	if err := errors.Join(yaml.Load([]byte(variants["a bridge"]), &values), yaml.Load([]byte(change), &own)); err != nil {
		panic(err)
	}
	of := at(values, "bridges", "a").(map[string]any)
	maps.Copy(of, own)
	maps.DeleteFunc(of, func(_ string, v any) bool { return v == nil })
	b, err := yaml.Dump(values)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// expanded is what Kubernetes makes of an argument or of the value of a variable: $(NAME) is a variable, and $$ is one $.
func expanded(t *testing.T, v any) (out []string) {
	t.Helper()
	for _, x := range list(v) {
		s := x.(string)
		if strings.Contains(strings.ReplaceAll(s, "$$", ""), "$(") {
			t.Errorf("Kubernetes puts a variable into %q", s)
		}
		out = append(out, strings.ReplaceAll(s, "$$", "$"))
	}
	return out
}

// A bridge starts the program exactly as the values say, gets its secrets as files, and nobody but a gateway reaches it.
func TestChartMakesBridges(t *testing.T) {
	objects := render(t, variants["everything"])
	found := map[string]object{}
	for _, o := range objects {
		found[o.String()] = o
	}
	pod := at(found["Deployment/gatehouse-bridge-tickets"].Spec, "template", "spec")
	server, install := at(pod, "containers", 0), at(pod, "initContainers", 0)
	command := expanded(t, at(server, "command"))
	if want := []string{
		"/bridge/" + bridge.Program, "serve", "--token-file", "/run/secrets/token", "--secret-env", "TICKETS_KEY=/run/secrets/env/TICKETS_KEY",
		"--secret-env", "TICKETS_TOKEN=/run/secrets/env/TICKETS_TOKEN", "--tls-cert", "/run/tls/tls.crt", "--tls-key", "/run/tls/tls.key", "--",
	}; !slices.Equal(command, want) {
		t.Errorf("the bridge is started with\n%q, want\n%q", command, want)
	}
	if got, want := expanded(t, at(server, "args")), []string{"/usr/local/bin/tickets-mcp", "--read-only", "$(PRICE) $$ \"{{ .Values }}\"\n"}; !slices.Equal(got, want) {
		t.Errorf("the program is %q, want %q", got, want)
	}
	variables := map[string]string{}
	for _, v := range list(at(server, "env")) {
		name, ok := at(v, "name").(string)
		if !ok {
			t.Errorf("the name of a variable is %v and no text", at(v, "name"))
		}
		variables[name] = expanded(t, []any{at(v, "value")})[0]
	}
	if got, want := variables, map[string]string{"PRICE": "$5: $(TICKETS_URL)", "TICKETS_URL": "https://tickets.example.com", "NO": "1", "true": "2"}; !maps.Equal(got, want) {
		t.Errorf("the variables are %q, want %q", got, want)
	}
	secrets := map[string]string{}
	for _, v := range list(at(pod, "volumes")) {
		for _, s := range list(at(v, "projected", "sources")) {
			secrets[at(s, "secret", "items", 0, "path").(string)] = fmt.Sprintf("%#v %#v", at(s, "secret", "name"), at(s, "secret", "items", 0, "key"))
		}
	}
	if want := map[string]string{"token": `"tickets-bridge" "bearer"`, "env/TICKETS_TOKEN": `"1" "null"`, "env/TICKETS_KEY": `"tickets-api" "key"`}; !maps.Equal(secrets, want) {
		t.Errorf("the files with secrets are %v, want %v", secrets, want)
	}
	if got := fmt.Sprint(at(install, "image"), at(install, "args"), at(install, "volumeMounts")); got != "registry.example.com/gatehouse-bridge:0.1.0[install /bridge] [map[mountPath:/bridge name:work]]" {
		t.Errorf("the bridge comes from %s", got)
	}
	if got := at(server, "lifecycle", "preStop", "sleep", "seconds"); got != 5 {
		t.Errorf("the server is told to stop after %v seconds, and until then requests still come in", got)
	}
	if got := fmt.Sprint(at(server, "volumeMounts", 0)); got != "map[mountPath:/bridge name:work readOnly:true]" {
		t.Errorf("the server gets the bridge as %s", got)
	}
	for name, scheme := range map[string]string{"tickets": "HTTPS", "wiki": "HTTP"} {
		for _, p := range []string{"startupProbe", "livenessProbe", "readinessProbe"} {
			get := at(found["Deployment/gatehouse-bridge-"+name].Spec, "template", "spec", "containers", 0, p, "httpGet")
			if fmt.Sprint(get) != "map[path:/healthz port:http scheme:"+scheme+"]" {
				t.Errorf("%s: %s asks %v", name, p, get)
			}
		}
		service := found["Service/gatehouse-bridge-"+name]
		if selector := at(service.Spec, "selector").(map[string]any); selector["app.kubernetes.io/component"] != "bridge-"+name || at(service.Spec, "ports", 0, "port") != 8080 {
			t.Errorf("%s: %v", service, service.Spec)
		}
		policy := found["NetworkPolicy/gatehouse-bridge-"+name]
		from := at(policy.Spec, "ingress", 0, "from")
		if len(list(policy.Spec["ingress"])) != 1 || len(list(from)) != 1 || at(from, 0, "podSelector", "matchLabels", "app.kubernetes.io/component") != "gateway" || at(from, 0, "namespaceSelector") != nil {
			t.Errorf("%s lets in %v", policy, policy.Spec["ingress"])
		}
		if want := map[string]int{"tickets": 2, "wiki": 0}[name]; len(list(policy.Spec["egress"])) != want { // the DNS and what is named, or nothing at all
			t.Errorf("%s lets out %v", policy, policy.Spec["egress"])
		}
	}
	way := 0
	for _, rule := range list(found["NetworkPolicy/gatehouse-gateway"].Spec["egress"]) {
		if e := at(rule, "to", 0, "podSelector", "matchExpressions", 0); fmt.Sprint(e) == "map[key:app.kubernetes.io/component operator:In values:[bridge-tickets bridge-wiki]]" &&
			at(rule, "ports", 0, "port") == 8080 && at(rule, "to", 0, "podSelector", "matchLabels", "app.kubernetes.io/instance") != nil {
			way++
		}
	}
	if way != 1 {
		t.Error("the gateway may not reach the bridges")
	}
	for _, o := range render(t, "") {
		if strings.Contains(o.String(), "bridge") {
			t.Errorf("%s: nobody has asked for it", o)
		}
	}

	// An image can need another user or its own directories. The pod is still a restricted one.
	other := pods(render(t, aBridge(`{podSecurityContext: {runAsUser: 1000680000, fsGroup: 7}, securityContext: {readOnlyRootFilesystem: false}}`)))["Deployment/gatehouse-bridge-a"]
	if got := weaknesses(other); !slices.Equal(got, []string{"runAsUser is 1000680000, want 65532", "server: readOnlyRootFilesystem is false, want true"}) || at(other, "spec", "securityContext", "fsGroup") != 7 {
		t.Errorf("with a user of its own: %q, %v", got, at(other, "spec", "securityContext"))
	}
}

// What is allowed and can still go wrong is said after the installation.
func TestChartWarnsAboutBridges(t *testing.T) {
	const image = "ATTENTION: bridges.a.image has no digest."
	const network = "ATTENTION: config.egress.private_networks is empty, so no connector can reach a bridge yet."
	for name, c := range map[string]struct {
		values     string
		says, lies []string
	}{
		"a tag":     {aBridge(`{}`), []string{image, network, "http://gatehouse-bridge-a:8080/mcp"}, nil},
		"a digest":  {aBridge(`{tls: {secret: x}, image: "registry.example.com/a:1@sha256:` + zeros + `"}`), []string{network, "https://gatehouse-bridge-a:8080/mcp"}, []string{image}},
		"a network": {aBridge(`{}`) + "\nconfig: {egress: {private_networks: [198.51.100.0/24]}}\n", []string{image}, []string{network}},
		"none":      {``, nil, []string{"bridge"}},
	} {
		notes := helmNotes(t, needed, c.values)
		for _, s := range c.says {
			if !strings.Contains(notes, s) {
				t.Errorf("%s: the notes do not say %q:\n%s", name, s, notes)
			}
		}
		for _, s := range c.lies {
			if strings.Contains(notes, s) {
				t.Errorf("%s: the notes say %q:\n%s", name, s, notes)
			}
		}
	}
}

func TestChartClosesTheNetwork(t *testing.T) {
	for name, values := range variants {
		if name == "no policies" {
			continue
		}
		t.Run(name, func(t *testing.T) {
			objects := render(t, values)
			policies := map[string]object{}
			for _, o := range objects {
				if o.Kind == "NetworkPolicy" {
					policies[o.Metadata.Name] = o
				}
			}
			everything := policies["gatehouse"]
			if len(list(everything.Spec["policyTypes"])) != 2 || everything.Spec["ingress"] != nil || everything.Spec["egress"] != nil {
				t.Errorf("the first policy is %v", everything.Spec)
			}
			for where, pod := range pods(objects) {
				labels, _ := at(pod, "metadata", "labels").(map[string]any)
				if !selects(everything, labels) {
					t.Errorf("%s: the policy that refuses everything does not count for it", where)
				}
				own := 0
				for _, p := range policies {
					if p.Metadata.Name == "gatehouse" || !selects(p, labels) {
						continue
					}
					own++
					if len(list(p.Spec["policyTypes"])) != 2 {
						t.Errorf("%s leaves a direction open", p)
					}
					if labels["app.kubernetes.io/component"] == "executor" && len(list(p.Spec["egress"])) > 0 {
						t.Errorf("%s gives the executor a way out: %v", p, p.Spec["egress"])
					}
					// A job that runs before the installation has only what comes with it.
					if annotations := p.Metadata.Annotations; strings.HasPrefix(where, "Job/") && annotations["helm.sh/hook"] != "" && annotations["helm.sh/hook-weight"] != "-10" {
						t.Errorf("%s comes after its job", p)
					}
				}
				if own == 0 {
					t.Errorf("%s has no policy of its own", where)
				}
				if strings.HasPrefix(where, "Job/") && !slices.ContainsFunc(slices.Collect(maps.Values(policies)), func(p object) bool {
					return p.Metadata.Annotations["helm.sh/hook"] != "" && selects(p, labels)
				}) {
					t.Errorf("%s runs before there is a policy for it", where)
				}
			}
			// The profiler and the metrics are for nobody but those who are named.
			for _, p := range policies {
				for _, rule := range list(p.Spec["ingress"]) {
					if at(rule, "from", 0) == nil {
						t.Errorf("%s lets everybody in: %v", p, rule)
					}
				}
			}
		})
	}
}

// selects says whether a policy is about a pod with these labels.
func selects(p object, labels map[string]any) bool {
	for k, v := range at(p.Spec, "podSelector", "matchLabels").(map[string]any) {
		if labels[k] != v {
			return false
		}
	}
	for _, e := range list(at(p.Spec, "podSelector", "matchExpressions")) {
		if !slices.Contains(list(at(e, "values")), labels[at(e, "key").(string)]) {
			return false
		}
	}
	return true
}

func TestChartKeepsCallsAlive(t *testing.T) {
	objects := render(t, variants["everything"])
	for name, pod := range pods(objects) { // a node that dies takes a part of the DNS with it, and the default of 5 seconds is longer than anybody waits for a connection
		if got := fmt.Sprint(at(pod, "spec", "dnsConfig", "options")); got != "[map[name:timeout value:1] map[name:attempts value:5]]" {
			t.Errorf("%s asks for names with %s", name, got)
		}
	}
	found := map[string]bool{}
	for _, o := range objects {
		switch o.String() {
		case "Deployment/gatehouse-gateway", "Deployment/gatehouse-executor":
			if at(o.Spec, "strategy", "rollingUpdate", "maxUnavailable") != 0 || o.Spec["replicas"] != nil {
				t.Errorf("%s: an upgrade takes a replica away, or sets back what the autoscaler decided", o)
			}
			// The DNS of a cluster often keeps an answer for 30 seconds, and nobody tells the gateways that all executors they know are gone.
			if seconds, _ := o.Spec["minReadySeconds"].(int); o.Metadata.Name == "gatehouse-executor" && seconds < 35 {
				t.Errorf("%s: the next one goes after %d seconds, before the gateways know the first new one", o, seconds)
			}
			spread := list(at(o.Spec, "template", "spec", "topologySpreadConstraints"))
			if len(spread) != 2 || at(spread[0], "whenUnsatisfiable") != "DoNotSchedule" || at(spread[0], "topologyKey") != "kubernetes.io/hostname" {
				t.Errorf("%s: %v", o, spread)
			}
			for _, p := range []string{"startupProbe", "livenessProbe", "readinessProbe"} {
				if at(o.Spec, "template", "spec", "containers", 0, p, "httpGet", "port") != "admin" {
					t.Errorf("%s has no %s", o, p)
				}
			}
		case "Deployment/gatehouse-retention":
			// Two at once would write to the same files, and one that ran once a night would leave the newest events without a copy.
			args := fmt.Sprint(at(o.Spec, "template", "spec", "containers", 0, "args"))
			if o.Spec["replicas"] != 1 || at(o.Spec, "strategy", "type") != "Recreate" || args != "[audit retention --every 24h]" {
				t.Errorf("%s: %v replicas, %v, %s", o, o.Spec["replicas"], o.Spec["strategy"], args)
			}
		case "PodDisruptionBudget/gatehouse-gateway", "PodDisruptionBudget/gatehouse-executor":
			if o.Spec["maxUnavailable"] != 1 {
				t.Errorf("%s: %v", o, o.Spec)
			}
		case "PodDisruptionBudget/gatehouse-datanode":
			t.Error("nobody can empty the node of the datanode")
		case "HTTPRoute/gatehouse-gateway":
			if at(o.Spec, "rules", 0, "timeouts", "request") != "0s" {
				t.Errorf("%s ends streams: %v", o, o.Spec)
			}
		case "Service/gatehouse-executor", "Service/gatehouse-datanode":
			if o.Spec["clusterIP"] != "None" {
				t.Errorf("%s sends all runs to one replica", o)
			}
		case "PodMonitor/gatehouse":
			if at(o.Spec, "podMetricsEndpoints", 0, "relabelings", 0, "replacement") != "gatehouse-$1" {
				t.Errorf("%s: no alert would find these metrics: %v", o, o.Spec)
			}
		case "HorizontalPodAutoscaler/gatehouse-gateway":
			if at(o.Spec, "metrics", 1, "pods", "metric", "name") != "gatehouse_tool_calls_running" {
				t.Errorf("%s: %v", o, o.Spec["metrics"])
			}
		case "HorizontalPodAutoscaler/gatehouse-executor": // 40 % of 30 places
			if at(o.Spec, "metrics", 1, "pods", "metric", "name") != "gatehouse_code_places_taken" || at(o.Spec, "metrics", 1, "pods", "target", "averageValue") != "12" {
				t.Errorf("%s: %v", o, o.Spec["metrics"])
			}
		default:
			continue
		}
		found[o.String()] = true
	}
	if len(found) != 11 {
		t.Errorf("only %v were looked at", found)
	}
}

// Who installs the chart gets the alerts and the dashboards of deploy/monitoring, which other tests look at, and not older ones.
func TestChartBringsTheMonitoring(t *testing.T) {
	files := map[string]string{"rules.yaml": "monitoring/rules.yaml"}
	dashboards, err := filepath.Glob("monitoring/dashboards/*.json")
	if err != nil || len(dashboards) < 3 {
		t.Fatal(dashboards, err)
	}
	for _, f := range dashboards {
		files[filepath.Base(f)] = f
	}
	copies, err := os.ReadDir(chart + "/files/monitoring")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range copies {
		if from := files[c.Name()]; from == "" || read(t, from) != read(t, chart+"/files/monitoring/"+c.Name()) {
			t.Errorf("%s is not the one in deploy/monitoring. Run: make generate", c.Name())
		}
	}
	if len(copies) != len(files) {
		t.Errorf("the chart has %d of %d files. Run: make generate", len(copies), len(files))
	}
	var want map[string]any
	if err := yaml.Load([]byte(read(t, "monitoring/rules.yaml")), &want); err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, o := range render(t, variants["everything"]) {
		switch {
		case o.Kind == "PrometheusRule":
			found++
			if !reflect.DeepEqual(o.Spec, want) || o.Metadata.Labels["release"] != "prometheus" {
				t.Errorf("%s has other rules, or the labels %v", o, o.Metadata.Labels)
			}
		case strings.HasPrefix(o.String(), "ConfigMap/gatehouse-dashboard-"):
			found++
			for name, text := range o.Data {
				if strings.TrimSpace(text) != strings.TrimSpace(read(t, files[name])) || o.Metadata.Labels["grafana_dashboard"] != "1" {
					t.Errorf("%s has another %s, or the labels %v", o, name, o.Metadata.Labels)
				}
			}
		}
	}
	if found != 1+len(dashboards) {
		t.Errorf("%d objects for the monitoring", found)
	}
	for _, o := range render(t, "") {
		if o.Kind == "PrometheusRule" || strings.Contains(o.Metadata.Name, "dashboard") {
			t.Errorf("%s: nobody has asked for it, and a cluster without the operator refuses it", o)
		}
	}
}

// Two installations can ask the same authority. Then the names in the certificates must differ, because a part accepts everybody who has its own.
func TestChartNamesTheInstallation(t *testing.T) {
	for name, domain := range map[string]string{"cert-manager": "gatehouse.internal", "their issuer": "gatehouse.somewhere.gatehouse.internal"} {
		n := 0
		for _, o := range render(t, variants[name]) {
			uris := list(o.Spec["uris"])
			if o.Kind != "Certificate" || len(uris) == 0 {
				continue
			}
			n++
			uri, err := url.Parse(uris[0].(string))
			if err != nil {
				t.Fatal(err)
			}
			got, role, err := tlsid.NameOf(&x509.Certificate{URIs: []*url.URL{uri}})
			if err != nil || got != domain || at(o.Spec, "dnsNames", 0) != role+"."+domain {
				t.Errorf("%s, %s: %s is for %s, %v", name, o, uri, o.Spec["dnsNames"], err)
			}
		}
		if n != 3 {
			t.Errorf("%s: %d certificates", name, n)
		}
	}
}

// An upgrade restarts only what has changed. It matters most for the datanode, whose tools do not answer meanwhile.
func TestChartRestartsNothingInVain(t *testing.T) {
	next := filepath.Join(t.TempDir(), "gatehouse")
	if err := os.CopyFS(next, os.DirFS(chart)); err != nil {
		t.Fatal(err)
	}
	about := regexp.MustCompile(`(?m)^version: .*$`).ReplaceAllString(read(t, chart+"/Chart.yaml"), "version: 9.9.9")
	if err := os.WriteFile(filepath.Join(next, "Chart.yaml"), []byte(about), 0o600); err != nil {
		t.Fatal(err)
	}
	const other = `config: {limits: {calls_per_minute: 700}}`
	text, err := helmTemplateOf(t, next, needed, variants["everything"], other)
	if err != nil {
		t.Fatal(err)
	}
	before, after := pods(render(t, variants["everything"])), pods(parse(t, text))
	for where, pod := range before {
		// Only the gateway has the setting that is another one now.
		if same := fmt.Sprint(pod) == fmt.Sprint(after[where]); same == (where == "Deployment/gatehouse-gateway") {
			t.Errorf("%s: the pods are the same: %v", where, same)
		}
	}
}

// secretStore is as much of the API of Kubernetes as the job for the certificates needs.
type secretStore struct {
	mu      sync.Mutex
	version int
	secrets map[string]map[string][]byte
	rv      map[string]string
	changed func(name string) // called with the lock
}

func (s *secretStore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	answer := func(status int, v any) {
		w.WriteHeader(status)
		e := json.NewEncoder(w)
		e.SetIndent("", "  ") // as the real one with ?pretty
		_ = e.Encode(v)
	}
	refuse := func(status int, why string) { answer(status, map[string]any{"kind": "Status", "message": why}) }
	path, ours := strings.CutPrefix(r.URL.Path, "/api/v1/namespaces/somewhere/secrets")
	if !ours || r.Header.Get("Authorization") != "Bearer a-token" {
		refuse(http.StatusForbidden, "who are you")
		return
	}
	var body struct {
		Metadata struct{ Name, ResourceVersion string }
		Data     map[string][]byte
	}
	if b, _ := io.ReadAll(r.Body); len(b) > 0 {
		if err := json.Unmarshal(b, &body); err != nil {
			refuse(http.StatusBadRequest, err.Error())
			return
		}
	}
	name := strings.TrimPrefix(path, "/")
	if r.Method == http.MethodPost {
		name = body.Metadata.Name
	}
	old, there := s.secrets[name]
	switch {
	case r.Method == http.MethodPost && there:
		refuse(http.StatusConflict, "it exists")
		return
	case r.Method != http.MethodPost && !there:
		refuse(http.StatusNotFound, "there is none")
		return
	case r.Method == http.MethodPatch && body.Metadata.ResourceVersion != s.rv[name]:
		refuse(http.StatusConflict, "somebody was faster")
		return
	}
	status := http.StatusOK
	if r.Method != http.MethodGet {
		if !there {
			old, status = map[string][]byte{}, http.StatusCreated
		}
		next := maps.Clone(old)
		maps.Copy(next, body.Data)
		s.version++
		s.secrets[name], s.rv[name] = next, strconv.Itoa(s.version)
		s.changed(name)
	}
	answer(status, map[string]any{"kind": "Secret", "metadata": map[string]any{"name": name, "resourceVersion": s.rv[name]}, "data": s.secrets[name]})
}

// The job runs with the script as it is, against a small API. At every moment each role has to trust the certificates of the others.
func TestChartChangesCertificatesSafely(t *testing.T) {
	for _, p := range []string{"curl", "base64", "cmp"} {
		if _, err := exec.LookPath(p); err != nil {
			t.Skip(err)
		}
	}
	roles := []string{tlsid.Gateway, tlsid.Executor, tlsid.Datanode}
	store := &secretStore{secrets: map[string]map[string][]byte{}, rv: map[string]string{}}
	server := httptest.NewTLSServer(store)
	defer server.Close()
	work, access := t.TempDir(), t.TempDir()
	for name, b := range map[string][]byte{
		"token": []byte("a-token"), "ca.crt": []byte("-----BEGIN CERTIFICATE-----\n" + base64.StdEncoding.EncodeToString(server.Certificate().Raw) + "\n-----END CERTIFICATE-----\n"),
	} {
		if err := os.WriteFile(filepath.Join(access, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	host, port, _ := strings.Cut(strings.TrimPrefix(server.URL, "https://"), ":")
	script := func(step, settle string) error {
		cmd := exec.CommandContext(t.Context(), "sh", chart+"/files/certificates.sh", step)
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"), "KUBERNETES_SERVICE_HOST=" + host, "KUBERNETES_SERVICE_PORT=" + port, "NAMESPACE=somewhere", "ROLES=" + strings.Join(roles, ","),
			"PREFIX=gatehouse-", "SUFFIX=-tls", "INSTANCE=gatehouse", "SETTLE=" + settle, "WORK=" + work, "ACCESS=" + access,
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("%w: %s", err, out)
		}
		return nil
	}
	run := func(valid, renewBefore time.Duration, between func()) error {
		if err := os.RemoveAll(work); err != nil {
			return err
		}
		if err := errors.Join(os.Mkdir(work, 0o700), script("load", "0")); err != nil {
			return err
		}
		if _, err := tlsid.Generate(t.Context(), filepath.Join(work, "new"), tlsid.GenerateOptions{Roles: roles, Valid: valid, RenewBefore: renewBefore}); err != nil {
			return err
		}
		between()
		return script("save", "0")
	}
	// Writes the Secrets as the pods would see them and lets the program itself judge.
	seen := t.TempDir()
	trusted := func() (problems []string) {
		for _, from := range roles {
			for _, to := range roles {
				pair := map[string][]byte{"ca.crt": store.secrets["gatehouse-"+from+"-tls"]["ca.crt"]}
				for _, f := range []string{"tls.crt", "tls.key"} {
					pair[f] = store.secrets["gatehouse-"+to+"-tls"][f]
				}
				for name, b := range pair {
					_ = os.WriteFile(filepath.Join(seen, name), b, 0o600)
				}
				if _, err := tlsid.Load(seen, to, slog.New(slog.DiscardHandler)); err != nil {
					problems = append(problems, fmt.Sprintf("%s does not trust %s: %v", from, to, err))
				}
			}
		}
		return problems
	}
	serials := func() string {
		store.mu.Lock()
		defer store.mu.Unlock()
		return string(store.secrets["gatehouse-gateway-tls"]["tls.crt"]) + string(store.secrets["gatehouse-datanode-tls"]["tls.crt"])
	}
	nothing := func() {}

	store.changed = func(string) {}
	if err := run(2*time.Hour, time.Hour, nothing); err != nil {
		t.Fatal(err)
	}
	if p := trusted(); len(store.secrets) != 3 || len(p) > 0 {
		t.Fatalf("after the first run: %d Secrets, %v", len(store.secrets), p)
	}
	first, version := serials(), store.version
	if err := run(2*time.Hour, time.Hour, nothing); err != nil || store.version != version {
		t.Fatalf("a run without need: %v, %d changes", err, store.version-version)
	}

	var broken []string
	store.changed = func(name string) {
		for _, p := range trusted() {
			broken = append(broken, name+" was changed, and then "+p)
		}
	}
	if err := run(48*time.Hour, 3*time.Hour, nothing); err != nil {
		t.Fatal(err)
	}
	if len(broken) > 0 || serials() == first {
		t.Errorf("a renewal: new certificates %v, broken in between: %v", serials() != first, broken)
	}

	// Another job was faster: this one has to give up before it breaks anything.
	before := serials()
	err := run(96*time.Hour, 49*time.Hour, func() {
		store.mu.Lock()
		defer store.mu.Unlock()
		store.version++
		store.rv["gatehouse-gateway-tls"] = strconv.Itoa(store.version)
	})
	if err == nil || !strings.Contains(err.Error(), "somebody was faster") || serials() != before || len(trusted()) > 0 {
		t.Errorf("with two jobs at once: %v, unchanged %v, %v", err, serials() == before, trusted())
	}

	// A new role gets its Secret, and the others go on.
	store.mu.Lock()
	delete(store.secrets, "gatehouse-executor-tls")
	store.changed = func(string) {}
	store.mu.Unlock()
	if err := run(96*time.Hour, time.Hour, nothing); err != nil || len(trusted()) > 0 {
		t.Errorf("a role without a Secret: %v, %v", err, trusted())
	}
}

// The guide names every value that somebody may set, and the values of the test cluster fit the chart.
func TestChartValuesAreDocumented(t *testing.T) {
	var values map[string]any
	if err := yaml.Load([]byte(read(t, chart+"/values.yaml")), &values); err != nil {
		t.Fatal(err)
	}
	guide := read(t, "../docs/kubernetes.md")
	scheduling := []string{"nodeSelector", "tolerations", "affinity", "priorityClassName", "podAnnotations", "podLabels"} // one sentence for all parts
	for name, v := range values {
		parts, _ := v.(map[string]any)
		if len(parts) == 0 && !strings.Contains(guide, "`"+name+"`") {
			t.Errorf("docs/kubernetes.md does not name %s", name)
		}
		for part := range parts {
			if want := "`" + name + "." + part + "`"; !slices.Contains(scheduling, part) && !strings.Contains(guide, want) {
				t.Errorf("docs/kubernetes.md does not name %s", want)
			}
		}
	}
	if len(values) < 15 {
		t.Errorf("only %d values were read", len(values))
	}
	if _, err := helmTemplate(t, read(t, "../test/cluster/values.yaml")); err != nil {
		t.Error(err)
	}
}
