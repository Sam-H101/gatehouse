{{/* What the schema cannot say: values that contradict each other or would give an installation that does not work. All mistakes at once, in plain words. */}}
{{- define "gatehouse.check" -}}
{{- $v := .Values -}}
{{- $c := $v.config -}}
{{- $wrong := list -}}

{{- $url := urlParse $v.publicUrl -}}
{{- if or (ne $url.scheme "https") (not $url.host) $url.path $url.query $url.fragment $url.userinfo -}}
{{- $wrong = append $wrong "publicUrl must be the address that people and apps use, with https:// and without a path, such as https://gatehouse.example.com" -}}
{{- end -}}
{{- if not $v.image.repository -}}
{{- $wrong = append $wrong "image.repository must name the gatehouse image in your registry. There is no public one" -}}
{{- end -}}
{{- if and $v.datanode.enabled (not $v.datanode.image.repository) -}}
{{- $wrong = append $wrong "datanode.image.repository must name the gatehouse-datanode image in your registry, or datanode.enabled must be false" -}}
{{- end -}}

{{- /* Secrets */ -}}
{{- $needed := list "databaseUrl" "masterKeys" -}}
{{- if $v.migration.enabled }}{{ $needed = append $needed "migrateUrl" }}{{ end -}}
{{- if $v.retention.enabled }}{{ $needed = append $needed "retentionUrl" }}{{ end -}}
{{- range $needed -}}
{{- if not (get $v.secrets .).name }}{{ $wrong = append $wrong (printf "secrets.%s.name must name a Secret that exists in the namespace of the release" .) }}{{ end -}}
{{- end -}}
{{- if and $v.retention.enabled (not $v.retention.claim) -}}
{{- $wrong = append $wrong "retention.claim must name a PersistentVolumeClaim for the days that leave the database, or retention.enabled must be false" -}}
{{- end -}}
{{- $files := list -}}
{{- $places := list "database-url" "database-listen-url" "master-keys" "valkey-password" -}}
{{- range $v.secrets.files -}}
{{- if has .file $places }}{{ $wrong = append $wrong (printf "secrets.files has %q, but a file of this name is there already" .file) }}{{ end -}}
{{- $places = append $places .file -}}
{{- $files = append $files (printf "file:/run/secrets/gatehouse/%s" .file) -}}
{{- end -}}

{{- /* Settings that belong to the chart */ -}}
{{- $own := dict
  "roles" "each part has its own" "public_url" "publicUrl" "shutdown_delay" "shutdown.delaySeconds" "shutdown_grace" "shutdown.graceSeconds"
  "internal" "the chart knows the addresses and certificates of the roles" "secrets" "secrets.masterKeys" "executor" "executor.config" "datanode" "datanode.config" -}}
{{- range $key := keys $own | sortAlpha -}}
{{- if hasKey $c $key }}{{ $wrong = append $wrong (printf "config.%s is set by the chart. Use instead: %s" $key (get $own $key)) }}{{ end -}}
{{- end -}}
{{- $inner := dict
  "http.listen" "nothing, the port is fixed" "http.admin_listen" "nothing, the port is fixed" "http.tls_cert" "nothing, TLS ends at the ingress controller"
  "http.tls_key" "nothing, TLS ends at the ingress controller" "database.url" "secrets.databaseUrl" "database.listen_url" "secrets.databaseListenUrl"
  "database.migrate_url" "secrets.migrateUrl, which no gateway may know" "database.retention_url" "secrets.retentionUrl, which no gateway may know"
  "valkey.password" "secrets.valkeyPassword" "valkey.ca" "trust.valkey" "audit.export_dir" "retention.claim" -}}
{{- range $key := keys $inner | sortAlpha -}}
{{- $part := splitList "." $key -}}
{{- if hasKey (get $c (index $part 0) | default dict) (index $part 1) }}{{ $wrong = append $wrong (printf "config.%s is set by the chart. Use instead: %s" $key (get $inner $key)) }}{{ end -}}
{{- end -}}
{{- range $key := list "slots" "memory_bytes" "manifest_keys" "worker" -}}
{{- if hasKey $v.executor.config $key }}{{ $wrong = append $wrong (printf "executor.config.%s is set by the chart. Use executor.slots, executor.runMemoryMiB or executor.manifestKeys" $key) }}{{ end -}}
{{- end -}}
{{- range $key := list "data_dir" "mounts" -}}
{{- if hasKey $v.datanode.config $key }}{{ $wrong = append $wrong (printf "datanode.config.%s is set by the chart. Use datanode.volume or datanode.mounts" $key) }}{{ end -}}
{{- end -}}

{{- /* Sign-in */ -}}
{{- $issuers := ($c.auth | default dict).issuers | default list -}}
{{- if not $issuers -}}
{{- $wrong = append $wrong "config.auth.issuers must name at least one OpenID Connect provider, or nobody can sign in" -}}
{{- end -}}
{{- range $issuers -}}
{{- if and .client_secret (not (has .client_secret $files)) -}}
{{- $wrong = append $wrong (printf "config.auth.issuers: the client_secret of %q must be file:/run/secrets/gatehouse/ and the name of a file in secrets.files. A secret never belongs into values" (.name | default .issuer | toString)) -}}
{{- end -}}
{{- end -}}

{{- /* Several gateways */ -}}
{{- $a := $v.gateway.autoscaling -}}
{{- $most := ternary $a.maxReplicas $v.gateway.replicas $a.enabled | int64 -}}
{{- $valkey := ($c.valkey | default dict).addresses -}}
{{- if and (gt $most 1) (not $valkey) -}}
{{- $wrong = append $wrong "config.valkey.addresses is needed as soon as there is more than one gateway: they count the limits there together. Without it, every gateway would count for itself" -}}
{{- end -}}
{{- range $part := list "gateway" "executor" -}}
{{- $s := (get $v $part).autoscaling -}}
{{- if gt (int64 $s.minReplicas) (int64 $s.maxReplicas) }}{{ $wrong = append $wrong (printf "%s.autoscaling.minReplicas must not be larger than maxReplicas" $part) }}{{ end -}}
{{- end -}}
{{- $conns := ($c.database | default dict).max_conns | default 20 | int64 -}}
{{- $worst := mul 2 $most (add 1 $conns) -}}
{{- if and $v.gateway.databaseConnections (gt $worst (int64 $v.gateway.databaseConnections)) -}}
{{- $wrong = append $wrong (printf "%d gateways can need %d connections to the database during an upgrade (twice the replicas, each with config.database.max_conns and one more), and gateway.databaseConnections says %d. Make max_conns or the replicas smaller, or allow more in the database" $most $worst (int64 $v.gateway.databaseConnections)) -}}
{{- end -}}

{{- /* Stopping */ -}}
{{- $mcp := $c.mcp | default dict -}}
{{- $longest := add (int64 $v.shutdown.delaySeconds) (include "gatehouse.seconds" ($mcp.confirm_wait | default "25s") | float64 | int64) (include "gatehouse.seconds" ($mcp.call_timeout | default "1m") | float64 | int64) -}}
{{- if le (int64 $v.shutdown.graceSeconds) $longest -}}
{{- $wrong = append $wrong (printf "shutdown.graceSeconds must be more than %d: shutdown.delaySeconds, config.mcp.confirm_wait and config.mcp.call_timeout together. Otherwise an upgrade cuts calls off" $longest) -}}
{{- end -}}

{{- /* Certificates */ -}}
{{- $t := $v.internalTLS -}}
{{- if and (eq $t.mode "job") (ge (int64 $t.job.renewBeforeDays) (int64 $t.job.validityDays)) -}}
{{- $wrong = append $wrong "internalTLS.job.renewBeforeDays must be less than validityDays" -}}
{{- end -}}
{{- if and (eq $t.mode "certManager") $t.certManager.issuerRef (not $t.certManager.namesAreReserved) -}}
{{- $wrong = append $wrong (printf "internalTLS.certManager.issuerRef names an authority that others may use too. Whoever gets a certificate for spiffe://%s/role/gateway from it is the gateway for the executor and the datanode. Reserve these names for this namespace and set internalTLS.certManager.namesAreReserved to true, or leave issuerRef empty: then the chart makes an authority of its own" (include "gatehouse.trustDomain" .)) -}}
{{- end -}}
{{- if eq $t.mode "existingSecret" -}}
{{- range splitList "," (include "gatehouse.roles" .) }}{{ if and . (not (get $t.existingSecrets .)) }}{{ $wrong = append $wrong (printf "internalTLS.existingSecrets.%s must name a Secret with tls.crt, tls.key and ca.crt" .) }}{{ end }}{{ end -}}
{{- end -}}

{{- /* The way in, and who may talk to whom */ -}}
{{- if and (or $v.httpRoute.enabled $v.ingress.enabled) (not (($c.http | default dict).trusted_proxies)) -}}
{{- $wrong = append $wrong "config.http.trusted_proxies must name the addresses of the pods of the ingress controller. Without it, everybody seems to come from the same address, and one person who mistypes a password locks out all" -}}
{{- end -}}
{{- if and $v.httpRoute.enabled (not $v.httpRoute.parentRefs) -}}
{{- $wrong = append $wrong "httpRoute.parentRefs must name the Gateway that the route belongs to" -}}
{{- end -}}
{{- if $v.networkPolicy.enabled -}}
{{- if not $v.networkPolicy.ingressFrom }}{{ $wrong = append $wrong "networkPolicy.ingressFrom must name the pods of the ingress controller, or nobody reaches the gateways" }}{{ end -}}
{{- if not $v.networkPolicy.database.to }}{{ $wrong = append $wrong "networkPolicy.database.to must say where the database is: an ipBlock, or a namespace and pods" }}{{ end -}}
{{- if and $valkey (not $v.networkPolicy.valkey.to) }}{{ $wrong = append $wrong "networkPolicy.valkey.to must say where Valkey is: an ipBlock, or a namespace and pods" }}{{ end -}}
{{- end -}}
{{- $mounts := list -}}
{{- range $v.datanode.mounts -}}
{{- if has .name $mounts }}{{ $wrong = append $wrong (printf "datanode.mounts has the name %q twice" .name) }}{{ end -}}
{{- $mounts = append $mounts .name -}}
{{- end -}}

{{- /* Bridges */ -}}
{{- if and $v.bridges (not $v.bridgeImage.repository) -}}
{{- $wrong = append $wrong "bridgeImage.repository must name the gatehouse-bridge image in your registry, because there are bridges. Every pod of a bridge gets the program from it" -}}
{{- end -}}
{{- range $key, $b := $v.bridges -}}
{{- $at := printf "bridges.%s" $key -}}
{{- $room := sub 63 (len (printf "%s-bridge-" (include "gatehouse.name" $))) | int -}}
{{- if gt (len $key) $room -}}
{{- $wrong = append $wrong (printf "%s: the name is too long for a Service. With this release it can have %d characters" $at $room) -}}
{{- end -}}
{{- if not $b.image -}}
{{- $wrong = append $wrong (printf "%s.image must name the image of the MCP server" $at) -}}
{{- else if not (regexMatch "(:[^/:@]+|@sha256:[0-9a-f]+)$" $b.image) -}}
{{- $wrong = append $wrong (printf "%s.image has neither a tag nor a digest, so it would be another program whenever its makers publish one" $at) -}}
{{- end -}}
{{- if not (first ($b.command | default list)) -}}
{{- $wrong = append $wrong (printf "%s.command must be the program to start and its arguments, as a list. The entrypoint of the image does not count: its documentation or \"docker image inspect\" says what it is" $at) -}}
{{- end -}}
{{- $token := $b.token | default dict -}}
{{- if not (and $token.secret $token.key) -}}
{{- $wrong = append $wrong (printf "%s.token must name a Secret and the key in it, with the token that the connector sends. Nobody may call a bridge without one" $at) -}}
{{- end -}}
{{- range $variable, $from := $b.secretEnv -}}
{{- if not (and $from.secret $from.key) }}{{ $wrong = append $wrong (printf "%s.secretEnv.%s must name a Secret and the key in it" $at $variable) }}{{ end -}}
{{- if hasKey ($b.env | default dict) $variable }}{{ $wrong = append $wrong (printf "%s has the variable %s in env and in secretEnv" $at $variable) }}{{ end -}}
{{- end -}}
{{- range $variable := concat (keys ($b.env | default dict)) (keys ($b.secretEnv | default dict)) | sortAlpha -}}
{{- if hasPrefix "GATEHOUSE_BRIDGE_" $variable }}{{ $wrong = append $wrong (printf "%s: names of variables with GATEHOUSE_BRIDGE_ are for the bridge, and the program never gets %s" $at $variable) }}{{ end -}}
{{- end -}}
{{- range $path := $b.writable -}}
{{- if regexMatch "^/(tmp|bridge|run|proc|sys|dev)(/|$)" $path }}{{ $wrong = append $wrong (printf "%s.writable has %s, which is there already or is for the system" $at $path) }}{{ end -}}
{{- end -}}
{{- if ne (len ($b.writable | default list)) (len ($b.writable | default list | uniq)) }}{{ $wrong = append $wrong (printf "%s.writable has a directory twice" $at) }}{{ end -}}
{{- end -}}

{{- if $wrong }}{{ fail (printf "\n\nGatehouse cannot be installed with these values:\n  - %s\nSee docs/kubernetes.md.\n" (join "\n  - " $wrong)) }}{{ end -}}
{{- end }}
