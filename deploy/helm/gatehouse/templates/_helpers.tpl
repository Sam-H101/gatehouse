{{/* Names. A release that is called gatehouse gives gatehouse-gateway, and one called test gives test-gatehouse-gateway. */}}
{{- define "gatehouse.name" -}}
{{- if contains "gatehouse" .Release.Name }}{{ .Release.Name | trunc 40 | trimSuffix "-" }}{{ else }}{{ printf "%s-gatehouse" (.Release.Name | trunc 30 | trimSuffix "-") }}{{ end }}
{{- end }}

{{/* Labels that select the pods of one part. They never change, because Kubernetes refuses that. The pods have no others: a version in a label would restart
them for a chart in which nothing has changed for them. Called with (list $ "gateway"). */}}
{{- define "gatehouse.selector" -}}
app.kubernetes.io/name: gatehouse
app.kubernetes.io/instance: {{ (index . 0).Release.Name }}
app.kubernetes.io/component: {{ index . 1 }}
{{- end }}

{{- define "gatehouse.labels" -}}
{{ include "gatehouse.selector" . }}
app.kubernetes.io/version: {{ (index . 0).Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ (index . 0).Release.Service }}
helm.sh/chart: {{ printf "%s-%s" (index . 0).Chart.Name (index . 0).Chart.Version | replace "+" "_" }}
{{- end }}

{{/* What a hook needs besides its own labels. Its objects are gone when it has worked, and stay when it has not, so that somebody can look. */}}
{{- define "gatehouse.hook" -}}
helm.sh/hook: {{ index . 0 }}
helm.sh/hook-weight: {{ index . 1 | quote }}
helm.sh/hook-delete-policy: before-hook-creation,hook-succeeded
{{- end }}

{{/* The image of a part. Called with (list $ .Values.image). */}}
{{- define "gatehouse.image" -}}
{{- $i := index . 1 -}}
{{ $i.repository }}{{ if $i.digest }}@{{ $i.digest }}{{ else }}:{{ $i.tag | default (index . 0).Chart.AppVersion }}{{ end }}
{{- end }}

{{/* Every pod has these, whatever the values say. It is the "restricted" Pod Security Standard and a bit more. */}}
{{- define "gatehouse.pod" -}}
automountServiceAccountToken: false
enableServiceLinks: false # Kubernetes would add variables such as GATEHOUSE_PORT, which the program takes for misspelled settings
securityContext:
  runAsNonRoot: true
  runAsUser: 65532
  runAsGroup: 65532
  fsGroup: 65532
  fsGroupChangePolicy: OnRootMismatch
  seccompProfile: {type: RuntimeDefault}
{{/* When a node dies, Kubernetes sends some of the questions for names to it for most of a minute. After 5 seconds, which is the default, it is too late to ask again. */ -}}
dnsConfig: {options: [{name: timeout, value: "1"}, {name: attempts, value: "5"}]}
{{- with .Values.imagePullSecrets }}
imagePullSecrets: {{ toYaml . | nindent 2 }}
{{- end }}
{{- end }}

{{- define "gatehouse.container" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities: {drop: [ALL]}
{{- end }}

{{/* Where a part may run. Called with (list $ "gateway" .Values.gateway). A node that is being emptied does not count, or its place would have to be filled first. */}}
{{- define "gatehouse.scheduling" -}}
{{- $v := index . 2 -}}
{{- with $v.nodeSelector }}
nodeSelector: {{ toYaml . | nindent 2 }}
{{- end }}
{{- with $v.tolerations }}
tolerations: {{ toYaml . | nindent 2 }}
{{- end }}
{{- with $v.affinity }}
affinity: {{ toYaml . | nindent 2 }}
{{- end }}
{{- with $v.priorityClassName }}
priorityClassName: {{ . | quote }}
{{- end }}
{{- if ne (index . 1) "datanode" }}
topologySpreadConstraints:
  {{- range $key, $when := dict "kubernetes.io/hostname" "DoNotSchedule" "topology.kubernetes.io/zone" "ScheduleAnyway" }}
  - topologyKey: {{ $key }}
    maxSkew: 1
    whenUnsatisfiable: {{ $when }}
    nodeTaintsPolicy: Honor
    matchLabelKeys: [pod-template-hash]
    labelSelector:
      matchLabels: {{- include "gatehouse.selector" (list (index $ 0) (index $ 1)) | nindent 8 }}
  {{- end }}
{{- end }}
{{- end }}

{{/* The admin listener answers as soon as the process lives, also while it waits for the database, and says "ready" when it can work. */}}
{{- define "gatehouse.probes" -}}
startupProbe:
  httpGet: {path: /healthz, port: admin}
  periodSeconds: 2
  failureThreshold: 45
livenessProbe:
  httpGet: {path: /healthz, port: admin}
  periodSeconds: 10
  timeoutSeconds: 5
  failureThreshold: 6
readinessProbe:
  httpGet: {path: /readyz, port: admin}
  periodSeconds: 3
  timeoutSeconds: 3
  failureThreshold: 2
{{- end }}

{{/* The end of every name in the certificates between the parts. A part accepts only peers with the same one as in its own certificate. An authority that others use
too signs for more than one installation, so there each has a name of its own. A namespace has no dot in its name, so no two installations get the same. */}}
{{- define "gatehouse.trustDomain" -}}
{{- if and (eq .Values.internalTLS.mode "certManager") .Values.internalTLS.certManager.issuerRef }}{{ .Release.Name }}.{{ .Release.Namespace }}.{{ end }}gatehouse.internal
{{- end }}

{{/* Memory in MiB from "512Mi" or "2Gi". The schema allows nothing else. */}}
{{- define "gatehouse.mebibytes" -}}
{{- if hasSuffix "Gi" . }}{{ mul (trimSuffix "Gi" . | int64) 1024 }}{{ else }}{{ trimSuffix "Mi" . | int64 }}{{ end }}
{{- end }}

{{/* What an executor needs: see the section "executor" in docs/configuration.md. At its limit the kernel would end all runs and not only the greedy one. */}}
{{- define "gatehouse.executorMemory" -}}
{{ add 256 (mul (int64 .Values.executor.slots) (add 16 (int64 .Values.executor.runMemoryMiB))) }}
{{- end }}

{{/* Seconds from a duration of the program such as 1m30s. Parts of a second do not matter here. */}}
{{- define "gatehouse.seconds" -}}
{{- $sum := 0 -}}
{{- range regexFindAll "[0-9.]+(ms|h|m|s)" (toString .) -1 -}}
{{- $n := regexFind "[0-9.]+" . | float64 -}}
{{- $unit := regexFind "[a-z]+" . -}}
{{- $sum = addf $sum (mulf $n (get (dict "h" 3600.0 "m" 60.0 "s" 1.0 "ms" 0.001) $unit)) -}}
{{- end -}}
{{ ceil $sum }}
{{- end }}

{{/* The files below /run/secrets/gatehouse of the gateway, as a list in JSON. */}}
{{- define "gatehouse.secretFiles" -}}
{{- $s := .Values.secrets -}}
{{- $out := list (dict "file" "database-url" "name" $s.databaseUrl.name "key" $s.databaseUrl.key) (dict "file" "master-keys" "name" $s.masterKeys.name "key" $s.masterKeys.key) -}}
{{- if $s.databaseListenUrl.name }}{{ $out = append $out (dict "file" "database-listen-url" "name" $s.databaseListenUrl.name "key" $s.databaseListenUrl.key) }}{{ end -}}
{{- if $s.valkeyPassword.name }}{{ $out = append $out (dict "file" "valkey-password" "name" $s.valkeyPassword.name "key" $s.valkeyPassword.key) }}{{ end -}}
{{- toJson (concat $out $s.files) -}}
{{- end }}

{{/* A volume with keys of Secrets as files. Called with a list of {file, name, key}. Without quotes, a name such as "no" or "1" would not be a text. */}}
{{- define "gatehouse.secretVolume" -}}
projected:
  defaultMode: 0440
  sources:
    {{- range . }}
    - secret: {name: {{ .name | quote }}, items: [{key: {{ .key | quote }}, path: {{ .file | quote }}}]}
    {{- end }}
{{- end }}

{{- define "gatehouse.databaseTrustMount" -}}
{{- if .Values.trust.database.configMap }}
- {name: database-ca, mountPath: /run/database-ca, readOnly: true}
{{- end }}
{{- end }}
{{- define "gatehouse.databaseTrustVolume" -}}
{{- with .Values.trust.database }}{{ if .configMap }}
- {name: database-ca, configMap: {name: {{ .configMap | quote }}, items: [{key: {{ .key | quote }}, path: ca.crt}]}}
{{- end }}{{ end }}
{{- end }}

{{/* The Secret with the certificate of a role. */}}
{{- define "gatehouse.certificate" -}}
{{- $t := (index . 0).Values.internalTLS -}}
{{- if eq $t.mode "existingSecret" }}{{ index $t.existingSecrets (index . 1) }}{{ else }}{{ include "gatehouse.name" (index . 0) }}-{{ index . 1 }}-tls{{ end }}
{{- end }}

{{/* The roles that have a certificate, separated by commas. The gateway needs one only to talk to the others. */}}
{{- define "gatehouse.roles" -}}
{{- $r := list -}}
{{- if .Values.executor.enabled }}{{ $r = append $r "executor" }}{{ end -}}
{{- if .Values.datanode.enabled }}{{ $r = append $r "datanode" }}{{ end -}}
{{- if $r }}{{ $r = prepend $r "gateway" }}{{ end -}}
{{- join "," $r -}}
{{- end }}

{{/* ---- Settings of the program ---- */}}

{{- define "gatehouse.sharedConfig" -}}
{{- $c := dict "shutdown_delay" (printf "%ds" (int64 .Values.shutdown.delaySeconds)) "shutdown_grace" (printf "%ds" (int64 .Values.shutdown.graceSeconds)) -}}
{{- range list "log_level" "telemetry" }}{{ if hasKey $.Values.config . }}{{ $_ := set $c . (get $.Values.config .) }}{{ end }}{{ end -}}
{{- if include "gatehouse.roles" . }}{{ $_ := set $c "internal" (dict "cert_dir" "/run/certs") }}{{ end -}}
{{- toJson $c -}}
{{- end }}

{{- define "gatehouse.executorSection" -}}
{{- $own := dict "slots" (int64 .Values.executor.slots) "memory_bytes" (mul (int64 .Values.executor.runMemoryMiB) 1048576) -}}
{{- toJson (merge $own .Values.executor.config) -}}
{{- end }}

{{- define "gatehouse.gatewayConfig" -}}
{{- $name := include "gatehouse.name" . -}}
{{- $own := include "gatehouse.sharedConfig" . | fromJson -}}
{{- $_ := set $own "roles" (list "gateway") -}}
{{- $_ := set $own "public_url" .Values.publicUrl -}}
{{- $_ := set $own "database" (dict "url" "file:/run/secrets/gatehouse/database-url") -}}
{{- if .Values.secrets.databaseListenUrl.name }}{{ $_ := set $own.database "listen_url" "file:/run/secrets/gatehouse/database-listen-url" }}{{ end -}}
{{- $_ := set $own "secrets" (dict "master_keys" "file:/run/secrets/gatehouse/master-keys") -}}
{{- $valkey := dict -}}
{{- if .Values.secrets.valkeyPassword.name }}{{ $_ := set $valkey "password" "file:/run/secrets/gatehouse/valkey-password" }}{{ end -}}
{{- if .Values.trust.valkey.configMap }}{{ $_ := set $valkey "ca" "/run/valkey-ca/ca.crt" }}{{ $_ := set $valkey "tls" true }}{{ end -}}
{{- if $valkey }}{{ $_ := set $own "valkey" $valkey }}{{ end -}}
{{- if .Values.executor.enabled -}}
{{- $_ := set $own.internal "executor_addr" (printf "dns:///%s-executor:7443" $name) -}}
{{- $_ := set $own "executor" (include "gatehouse.executorSection" . | fromJson) -}}
{{- end -}}
{{- if .Values.datanode.enabled }}{{ $_ := set $own.internal "datanode_addr" (printf "dns:///%s-datanode:7443" $name) }}{{ end -}}
{{- toYaml (mergeOverwrite (deepCopy .Values.config) $own) -}}
{{- end }}

{{- define "gatehouse.executorConfig" -}}
{{- $own := include "gatehouse.sharedConfig" . | fromJson -}}
{{- $_ := set $own "roles" (list "executor") -}}
{{- $_ := unset $own "telemetry" -}}{{/* it has no way to send anything */}}
{{- $_ := set $own "executor" (include "gatehouse.executorSection" . | fromJson) -}}
{{- $_ := set $own.executor "manifest_keys" .Values.executor.manifestKeys -}}
{{- toYaml $own -}}
{{- end }}

{{- define "gatehouse.datanodeConfig" -}}
{{- $own := include "gatehouse.sharedConfig" . | fromJson -}}
{{- $_ := set $own "roles" (list "datanode") -}}
{{- $mounts := dict -}}
{{- range .Values.datanode.mounts }}{{ $_ := set $mounts .name (printf "/srv/%s" .name) }}{{ end -}}
{{- $_ := set $own "datanode" (merge (dict "data_dir" "/var/lib/gatehouse" "mounts" $mounts) .Values.datanode.config) -}}
{{- toYaml $own -}}
{{- end }}

{{/* The pod that makes certificates. Called with (list $ "name of the account"). The token goes only to the two containers that talk to Kubernetes, and what
they handle stays in memory. */}}
{{- define "gatehouse.certificatePod" -}}
{{- $r := index . 0 -}}
{{- $account := index . 1 -}}
{{- $job := $r.Values.internalTLS.job -}}
metadata:
  labels: {{- include "gatehouse.selector" (list $r "certificates") | nindent 4 }}
spec:
  {{- include "gatehouse.pod" $r | nindent 2 }}
  serviceAccountName: {{ $account }}
  restartPolicy: Never
  {{- range $step := list "load" "make" "save" }}
  {{- if eq $step "load" }}
  initContainers:
  {{- else if eq $step "save" }}
  containers:
  {{- end }}
    - name: {{ $step }}
      {{- if eq $step "make" }}
      image: {{ include "gatehouse.image" (list $r $r.Values.image) }}
      imagePullPolicy: {{ $r.Values.image.pullPolicy }}
      args: [certs, --dir, /work/new, --roles, {{ include "gatehouse.roles" $r | quote }}, --valid, {{ mul 24 (int64 $job.validityDays) }}h, --renew-before, {{ mul 24 (int64 $job.renewBeforeDays) }}h, --settle, 0s]
      {{- else }}
      image: {{ include "gatehouse.image" (list $r $job.image) }}
      command: [sh, /scripts/certificates.sh, {{ $step }}]
      env:
        - {name: NAMESPACE, valueFrom: {fieldRef: {fieldPath: metadata.namespace}}}
        - {name: ROLES, value: {{ include "gatehouse.roles" $r | quote }}}
        - {name: PREFIX, value: "{{ include "gatehouse.name" $r }}-"}
        - {name: SUFFIX, value: -tls}
        - {name: INSTANCE, value: {{ $r.Release.Name | quote }}}
        - {name: SETTLE, value: {{ $job.settleSeconds | quote }}}
      {{- end }}
      resources: {requests: {cpu: 20m, memory: 32Mi}, limits: {cpu: 500m, memory: 128Mi}}
      securityContext: {{- include "gatehouse.container" $r | nindent 8 }}
      volumeMounts:
        - {name: work, mountPath: /work}
        {{- if ne $step "make" }}
        - {name: scripts, mountPath: /scripts, readOnly: true}
        - {name: api, mountPath: /run/api, readOnly: true}
        {{- end }}
  {{- end }}
  volumes:
    - {name: work, emptyDir: {medium: Memory, sizeLimit: 8Mi}}
    - {name: scripts, configMap: {name: {{ $account }}}}
    - name: api
      projected:
        defaultMode: 0440
        sources:
          - serviceAccountToken: {path: token, expirationSeconds: 3600}
          - configMap: {name: kube-root-ca.crt, items: [{key: ca.crt, path: ca.crt}]}
{{- end }}

{{/* ---- Rules of the network policies ---- */}}

{{- define "gatehouse.ports" -}}
{{- range . }}
- {port: {{ int64 . }}, protocol: TCP}
{{- end }}
{{- end }}

{{- define "gatehouse.monitoring" -}}
{{- with .Values.networkPolicy.monitoringFrom }}
- from: {{- toYaml . | nindent 4 }}
  ports: [{port: admin, protocol: TCP}]
{{- end }}
{{- end }}

{{- define "gatehouse.fromGateway" -}}
- from:
    - podSelector:
        matchLabels: {{- include "gatehouse.selector" (list . "gateway") | nindent 10 }}
  ports: [{port: grpc, protocol: TCP}]
{{- end }}

{{- define "gatehouse.toDNS" -}}
- to: {{- toYaml .Values.networkPolicy.dns.to | nindent 4 }}
  ports: [{port: 53, protocol: UDP}, {port: 53, protocol: TCP}]
{{- end }}

{{- define "gatehouse.toDatabase" -}}
- to: {{- toYaml .Values.networkPolicy.database.to | nindent 4 }}
  ports: {{- include "gatehouse.ports" .Values.networkPolicy.database.ports | nindent 4 }}
{{- end }}
