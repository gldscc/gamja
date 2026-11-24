{{- define "gamja.name" -}}{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}{{- end -}}
{{- define "gamja.fullname" -}}
{{- if .Values.fullnameOverride -}}{{- .Values.fullnameOverride | trunc 50 | trimSuffix "-" -}}
{{- else -}}{{- printf "%s-%s" .Release.Name (include "gamja.name" .) | trunc 50 | trimSuffix "-" -}}{{- end -}}
{{- end -}}
{{- define "gamja.labels" -}}
app.kubernetes.io/name: {{ include "gamja.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | quote }}
{{- end -}}
{{- define "gamja.selector" -}}
app.kubernetes.io/name: {{ include "gamja.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: owner
{{- end -}}
{{- define "gamja.claim" -}}
{{- if .Values.storage.existingClaim -}}{{- .Values.storage.existingClaim -}}
{{- else if eq .Values.storage.claimMode "template" -}}{{- printf "data-%s-0" (include "gamja.fullname" .) -}}
{{- else -}}{{- printf "%s-data" (include "gamja.fullname" .) -}}{{- end -}}
{{- end -}}
{{- define "gamja.approvalClaim" -}}
{{- if .Values.storage.existingApprovalClaim -}}{{- .Values.storage.existingApprovalClaim -}}
{{- else -}}{{- printf "%s-approval" (include "gamja.fullname" .) -}}{{- end -}}
{{- end -}}
{{- define "gamja.devices" -}}
{{- $devices := list (include "gamja.primaryPath" .) -}}
{{- range .Values.storage.additionalDevices }}{{- $devices = append $devices .devicePath }}{{ end -}}
{{- $devices | toJson -}}
{{- end -}}
{{- define "gamja.primaryPath" -}}
{{- if eq .Values.storage.volumeMode "Filesystem" -}}/var/lib/gamja/data/pool.img{{- else -}}/dev/gamja0{{- end -}}
{{- end -}}
{{- define "gamja.candidatePaths" -}}
{{- $paths := list -}}
{{- range .Values.storage.candidateDevices }}{{- $paths = append $paths .devicePath }}{{ end -}}
{{- $paths | toJson -}}
{{- end -}}
{{- define "gamja.rawDevices" -}}
{{- if eq .Values.storage.volumeMode "Block" }}
- {name: data, devicePath: /dev/gamja0}
{{- end }}
{{- range $i, $device := .Values.storage.additionalDevices }}
- {name: data-{{ add $i 1 }}, devicePath: {{ $device.devicePath | quote }}}
{{- end }}
{{- range $i, $device := .Values.storage.candidateDevices }}
- {name: candidate-{{ add $i 1 }}, devicePath: {{ $device.devicePath | quote }}}
{{- end }}
{{- end -}}
{{- define "gamja.memberClaims" -}}
{{- range $i, $device := .Values.storage.additionalDevices }}
- name: data-{{ add $i 1 }}
  persistentVolumeClaim:
    claimName: {{ $device.claimName | quote }}
{{- end }}
{{- range $i, $device := .Values.storage.candidateDevices }}
- name: candidate-{{ add $i 1 }}
  persistentVolumeClaim:
    claimName: {{ $device.claimName | quote }}
{{- end }}
{{- end -}}
{{- define "gamja.image" -}}{{- printf "%s:%s" .Values.image.repository .Values.image.tag -}}{{- end -}}
{{- define "gamja.authBind" -}}{{- if .Values.auth.loopbackOnly -}}127.0.0.1:9400{{- else -}}0.0.0.0:9400{{- end -}}{{- end -}}
{{- define "gamja.podSecurity" -}}
runAsUser: {{ .Values.securityContext.runAsUser }}
runAsGroup: {{ .Values.securityContext.runAsGroup }}
runAsNonRoot: {{ ne (int .Values.securityContext.runAsUser) 0 }}
seccompProfile:
  type: RuntimeDefault
{{- if ne .Values.securityContext.fsGroup nil }}
fsGroup: {{ .Values.securityContext.fsGroup }}
{{- end }}
{{- end -}}
{{- define "gamja.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop: [ALL]
{{- end -}}
{{- define "gamja.validate" -}}
{{- if and .Values.objectRouting.ownerServicePort (or (empty .Values.objectRouting.toml) (empty .Values.objectRouting.peerSecret)) }}{{ fail "object owner Service requires routing configuration and peer Secret" }}{{ end -}}
{{- if and .Values.objectRouting.ownerServicePort .Values.networkPolicy.enabled (empty .Values.objectRouting.ingressPeers) }}{{ fail "object owner NetworkPolicy requires explicit ingress peers" }}{{ end -}}

{{- if ne (int .Values.replicaCount) 1 }}{{ fail "replicaCount must equal 1: an embedded Pool has exactly one owner" }}{{ end -}}
{{- if lt (int .Values.terminationGracePeriodSeconds) (add (int .Values.native.drainTimeoutSeconds) 35) }}{{ fail "terminationGracePeriodSeconds must be >= native.drainTimeoutSeconds + 35" }}{{ end -}}
{{- if and .Values.s3.enabled (gt (add (int .Values.s3.requestTimeoutSeconds) 2) (int .Values.native.drainTimeoutSeconds)) }}{{ fail "native.drainTimeoutSeconds must exceed s3.requestTimeoutSeconds by at least 2" }}{{ end -}}
{{- if and .Values.nfs.enabled (empty .Values.nfs.allowedPeers) }}{{ fail "nfs.allowedPeers must explicitly list trusted client IPs when NFS is enabled" }}{{ end -}}
{{- if and (not (empty .Values.auth.mappingFiles)) (empty .Values.auth.mappingConfigMap) }}{{ fail "auth.mappingFiles requires auth.mappingConfigMap" }}{{ end -}}
{{- $paths := dict "/dev/gamja0" true -}}
{{- $claims := dict (include "gamja.claim" .) true -}}
{{- if eq .Values.storage.volumeMode "Block" -}}
{{- $approvalClaim := include "gamja.approvalClaim" . -}}
{{- if hasKey $claims $approvalClaim }}{{ fail "storage.existingApprovalClaim must name a distinct Filesystem PVC" }}{{ end -}}
{{- $_ := set $claims $approvalClaim true -}}
{{- end -}}
{{- if gt (add (len .Values.storage.additionalDevices) (len .Values.storage.candidateDevices)) 31 }}{{ fail "total members and candidates cannot exceed 32 devices including the primary" }}{{ end -}}
{{- range concat .Values.storage.additionalDevices .Values.storage.candidateDevices -}}
{{- if or (hasKey $paths .devicePath) (hasKey $claims .claimName) }}{{ fail "additionalDevices and candidateDevices must use distinct PVC names and device paths, including the primary member" }}{{ end -}}
{{- $_ := set $paths .devicePath true -}}{{- $_ := set $claims .claimName true -}}
{{- end -}}
{{- if .Values.auth.loopbackOnly -}}
{{- if or .Values.ingress.enabled .Values.auth.oidc.enabled .Values.auth.trustedProxyIPs .Values.auth.trustedProxyCIDRs (empty .Values.auth.bootstrapAdminPasswordEnv) (not (regexMatch "^http://127[.]0[.]0[.]1(:[0-9]+)?/?$" .Values.auth.publicOrigin)) }}{{ fail "loopback console requires a local bootstrap admin, HTTP 127.0.0.1 origin, and no Ingress, OIDC or trusted proxies" }}{{ end -}}
{{- else -}}
{{- if or (not (hasPrefix "https://" .Values.auth.publicOrigin)) (and (empty .Values.auth.trustedProxyIPs) (empty .Values.auth.trustedProxyCIDRs)) }}{{ fail "non-loopback auth requires HTTPS publicOrigin and explicit trustedProxyIPs or trustedProxyCIDRs" }}{{ end -}}
{{- end -}}
{{- if .Values.block.enabled -}}
{{- if or (empty .Values.block.existingClaim) (hasKey $claims .Values.block.existingClaim) }}{{ fail "block.existingClaim must name a distinct existing filesystem PVC" }}{{ end -}}
{{- if or (empty .Values.block.tokenSecretName) (empty .Values.block.writer) (eq .Values.block.writer "00000000000000000000000000000000") }}{{ fail "Block requires a token Secret and a nonzero writer identity" }}{{ end -}}
{{- if and .Values.native.limits (hasKey .Values.native.limits "memory_bytes") (ne .Values.native.limits.memory_bytes nil) -}}
{{- if ge (int64 .Values.block.memoryBytes) (int64 .Values.native.limits.memory_bytes) }}{{ fail "block.memoryBytes must leave a memory share for the main Pool" }}{{ end -}}
{{- end -}}
{{- end -}}
{{- if .Values.registry.enabled -}}
{{- if not .Values.auth.oidc.enabled }}{{ fail "registry requires external OIDC" }}{{ end -}}
{{- if and (empty .Values.registry.trustedProxyIPs) (empty .Values.registry.trustedProxyCIDRs) }}{{ fail "registry requires explicit actual TLS proxy peers" }}{{ end -}}
{{- $registryOrigin := urlParse .Values.registry.publicOrigin -}}
{{- if or (ne (get $registryOrigin "scheme") "https") (not (has (get $registryOrigin "path") (list "" "/"))) }}{{ fail "registry publicOrigin requires HTTPS root origin" }}{{ end -}}
{{- if gt (add (int .Values.registry.requestTimeoutSeconds) 2) (int .Values.native.drainTimeoutSeconds) }}{{ fail "drain timeout must exceed registry request timeout by at least 2" }}{{ end -}}
{{- if gt (int .Values.registry.storageWorkers) (int .Values.native.maxBlockingWorkers) }}{{ fail "registry storageWorkers exceeds native worker limit" }}{{ end -}}
{{- if lt (int64 .Values.registry.manifestMemoryBytes) (mul (int64 .Values.registry.maxManifestBytes) 4) }}{{ fail "registry manifestMemoryBytes must cover four maximum manifests" }}{{ end -}}
{{- if gt (int64 .Values.registry.maxPatchBytes) (int64 .Values.registry.maxBlobBytes) }}{{ fail "registry maxPatchBytes exceeds maxBlobBytes" }}{{ end -}}
{{- if lt (int64 .Values.registry.maxSpoolBytes) (int64 .Values.registry.maxBlobBytes) }}{{ fail "registry maxSpoolBytes must cover maxBlobBytes" }}{{ end -}}
{{- if .Values.ingress.enabled -}}
{{- if or (ne (get $registryOrigin "hostname") .Values.ingress.registryHost) (eq .Values.ingress.registryHost .Values.ingress.authHost) (and .Values.s3.enabled (eq .Values.ingress.registryHost .Values.ingress.s3Host)) }}{{ fail "registry ingress host must match registry publicOrigin and differ from auth/S3" }}{{ end -}}
{{- end -}}
{{- end -}}
{{- if .Values.formatJob.enabled -}}
{{- if or .Values.storage.additionalDevices .Values.storage.candidateDevices .Values.storage.expectedPoolId }}{{ fail "initialization accepts only a primary PVC with no expected Pool UUID" }}{{ end -}}
{{- if .Values.daemon.enabled }}{{ fail "formatJob requires daemon.enabled=false; never format while the daemon owns the PVC" }}{{ end -}}
{{- if not .Values.formatJob.acknowledgeDataDestruction }}{{ fail "formatJob requires explicit acknowledgeDataDestruction=true" }}{{ end -}}
{{- if empty .Values.formatJob.operationId }}{{ fail "formatJob requires an explicit unique operationId" }}{{ end -}}
{{- if and (empty .Values.storage.existingClaim) (eq .Values.storage.claimMode "template") }}{{ fail "formatJob requires an existingClaim or standalone PVC; a disabled StatefulSet cannot create its claim template" }}{{ end -}}
{{- if eq .Values.storage.volumeMode "Filesystem" -}}
{{- $bytes := int64 .Values.storage.imageCapacityBytes -}}
{{- if or (lt $bytes 1048576) (ne (mod $bytes 4096) 0) }}{{ fail "Filesystem initialization requires a page-aligned storage.imageCapacityBytes of at least 1 MiB" }}{{ end -}}
{{- end -}}
{{- end -}}
{{- if .Values.inspectionJob.enabled -}}
{{- if or .Values.daemon.enabled .Values.formatJob.enabled }}{{ fail "inspectionJob requires daemon.enabled=false and formatJob.enabled=false" }}{{ end -}}
{{- if empty .Values.inspectionJob.operationId }}{{ fail "inspectionJob requires an explicit unique operationId" }}{{ end -}}
{{- if and (empty .Values.storage.existingClaim) (eq .Values.storage.claimMode "template") }}{{ fail "inspectionJob requires an existingClaim or standalone PVC" }}{{ end -}}
{{- end -}}
{{- if eq (.Values.storage.expectedPoolId | lower) "00000000000000000000000000000000" }}{{ fail "storage.expectedPoolId must be a nonzero Pool UUID" }}{{ end -}}
{{- if hasKey .Values.podAnnotations "checksum/config" }}{{ fail "podAnnotations cannot override checksum/config" }}{{ end -}}
{{- if .Values.ingress.enabled -}}
{{- if not .Values.daemon.enabled }}{{ fail "Ingress requires daemon.enabled=true" }}{{ end -}}
{{- if or (empty .Values.ingress.className) (empty .Values.ingress.tlsSecretName) }}{{ fail "Ingress requires explicit className and existing tlsSecretName" }}{{ end -}}
{{- $origin := urlParse .Values.auth.publicOrigin -}}
{{- if or (ne (get $origin "scheme") "https") (ne (get $origin "hostname") .Values.ingress.authHost) (not (has (get $origin "path") (list "" "/"))) }}{{ fail "auth.publicOrigin must be the HTTPS root origin of ingress.authHost" }}{{ end -}}
{{- if and .Values.s3.enabled (eq .Values.ingress.authHost .Values.ingress.s3Host) }}{{ fail "Ingress auth and S3 hosts must be distinct" }}{{ end -}}
{{- $trusted := not (empty .Values.auth.trustedProxyCIDRs) -}}
{{- range .Values.auth.trustedProxyIPs }}{{- if not (has . (list "127.0.0.1" "::1")) }}{{- $trusted = true -}}{{ end }}{{ end -}}
{{- if not $trusted }}{{ fail "Ingress requires actual trusted TLS proxy IPs/CIDRs; loopback defaults do not trust ingress Pods" }}{{ end -}}
{{- range $annotation := list "nginx.ingress.kubernetes.io/rewrite-target" "ingress.kubernetes.io/rewrite-target" "nginx.ingress.kubernetes.io/upstream-vhost" "haproxy.org/path-rewrite" -}}
{{- if hasKey $.Values.ingress.annotations $annotation }}{{ fail "Ingress Host/path rewrite annotations break S3 SigV4 and are not supported" }}{{ end -}}
{{- end -}}
{{- end -}}
{{- $required := list "GAMJA_CONFIG__DEVICES" "GAMJA_CONFIG__CONTROL_SOCKET" "GAMJA_CONFIG__DRAIN_TIMEOUT_SECONDS" "GAMJA_CONFIG__HEALTH__BIND" "GAMJA_CONFIG__AUTH__BIND" -}}
{{- if eq .Values.storage.volumeMode "Block" -}}{{- $required = append $required "GAMJA_CONFIG__APPROVAL_DIRECTORY" -}}{{- end -}}
{{- if .Values.auth.loopbackOnly -}}
{{- $required = concat $required (list "GAMJA_CONFIG__AUTH__ALLOW_INSECURE_LOOPBACK" "GAMJA_CONFIG__AUTH__PUBLIC_ORIGIN" "GAMJA_CONFIG__AUTH__TRUSTED_PROXY_IPS" "GAMJA_CONFIG__AUTH__TRUSTED_PROXY_CIDRS" "GAMJA_CONFIG__AUTH__OIDC") -}}
{{- end -}}
{{- if .Values.controlPlane.clientSecret }}{{- $required = append $required "GAMJA_CONFIG__CONTROL_PLANE" -}}{{ end -}}
{{- if .Values.objectRouting.toml }}{{- $required = append $required "GAMJA_CONFIG__OBJECT_ROUTING" -}}{{ end -}}
{{- if .Values.storage.expectedPoolId }}{{- $required = append $required "GAMJA_CONFIG__EXPECTED_POOL_ID" -}}{{ end -}}
{{- if .Values.storage.candidateDevices }}{{- $required = append $required "GAMJA_CONFIG__CONSOLE__JOIN_CANDIDATES" -}}{{ end -}}
{{- if .Values.s3.enabled }}{{- $required = append (append $required "GAMJA_CONFIG__S3__BIND") "GAMJA_CONFIG__S3__WORK_DIRECTORY" -}}{{ end -}}
{{- if .Values.registry.enabled }}{{- $required = append (append $required "GAMJA_CONFIG__REGISTRY__BIND") "GAMJA_CONFIG__REGISTRY__WORK_DIRECTORY" -}}{{ end -}}
{{- if .Values.nfs.enabled }}{{- $required = append $required "GAMJA_CONFIG__NFS__BIND" -}}{{ end -}}
{{- if .Values.block.enabled }}{{- $required = append (append $required "GAMJA_CONFIG__BLOCK") "GAMJA_CONFIG__STORAGE__COORDINATED_IO" -}}{{ end -}}
{{- $seen := dict -}}
{{- range .Values.extraEnv -}}
{{- $name := upper .name -}}
{{- if hasKey $seen $name }}{{ fail (printf "duplicate environment variable: %s" $name) }}{{ end -}}
{{- $_ := set $seen $name true -}}
{{- if not (or (hasPrefix "GAMJA_CONFIG__" $name) (has $name (list "RUST_LOG" "RUST_BACKTRACE" "GLIBC_TUNABLES"))) }}{{ fail "extraEnv accepts only nonsecret GAMJA_CONFIG__ fields or Rust logging/GLIBC_TUNABLES options; use secrets.environment for secrets" }}{{ end -}}
{{- range $reserved := $required -}}
{{- if or (eq $name $reserved) (hasPrefix (printf "%s__" $reserved) $name) (hasPrefix (printf "%s__" $name) $reserved) }}{{ fail (printf "extraEnv overlaps required owner setting: %s" $name) }}{{ end -}}
{{- end -}}
{{- range $other := keys $seen -}}
{{- if and (ne $name $other) (or (hasPrefix (printf "%s__" $other) $name) (hasPrefix (printf "%s__" $name) $other)) }}{{ fail "extraEnv contains overlapping parent/child settings" }}{{ end -}}
{{- end -}}
{{- end -}}
{{- range .Values.secrets.environment -}}
{{- if or (hasKey $seen .name) (hasPrefix "GAMJA_CONFIG__" (upper .name)) }}{{ fail "secret environment names must be unique raw secret names, outside GAMJA_CONFIG__" }}{{ end -}}
{{- if or (and (hasSuffix "_FILE" .name) (hasKey $seen (trimSuffix "_FILE" .name))) (hasKey $seen (printf "%s_FILE" .name)) }}{{ fail "raw secret value and _FILE sources are mutually exclusive" }}{{ end -}}
{{- $_ := set $seen .name true -}}
{{- end -}}
{{- end -}}
