{{- define "gamja-block.name" -}}{{ printf "%s-block" .Release.Name | trunc 56 | trimSuffix "-" }}{{- end -}}
{{- define "gamja-block.selector" -}}
app.kubernetes.io/name: gamja-block
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
{{- define "gamja-block.image" -}}{{ printf "%s:%s" .Values.image.repository .Values.image.tag }}{{- end -}}
{{- define "gamja-block.claim" -}}{{ default (printf "%s-state" (include "gamja-block.name" .)) .Values.controller.stateClaim }}{{- end -}}
{{- define "gamja-block.validate" -}}
{{- $id := "^[0-9a-fA-F]{32}$" -}}
{{- if or (not (regexMatch $id .Values.controller.clusterId)) (eq .Values.controller.clusterId "00000000000000000000000000000000") (empty .Values.controller.credentialsSecret) }}{{ fail "controller needs clusterId and a credential Secret" }}{{ end -}}
{{- if or (lt (len .Values.controller.owners) 2) (gt (len .Values.controller.owners) 64) }}{{ fail "configure 2..64 independent COW Block owners" }}{{ end -}}
{{- $pools := dict -}}{{- $addresses := dict -}}
{{- range .Values.controller.owners -}}
{{- $pool := lower .pool -}}
{{- if or (not (regexMatch $id $pool)) (eq $pool "00000000000000000000000000000000") (empty .address) (lt (int64 .epoch) 1) (lt (int64 .capacityBytes) 65536) (lt (int .shard) 0) (gt (int .shard) 65535) (hasKey $pools $pool) (hasKey $addresses .address) }}{{ fail "owners require valid shards, distinct Pool UUIDs and endpoints with capacity and a nonzero epoch" }}{{ end -}}
{{- if and $.Values.controller.rendezvous (empty .node) }}{{ fail "rendezvous owners require a physical node identity" }}{{ end -}}
{{- if and (hasKey . "weight") (or (lt (int .weight) 1) (gt (int .weight) 32)) }}{{ fail "Block owner weight must be 1..32" }}{{ end -}}
{{- $_ := set $pools $pool true -}}{{- $_ := set $addresses .address true -}}
{{- end -}}
{{- if or (not (hasPrefix "/" .Values.node.kubeletRoot)) (not (hasPrefix "/" .Values.node.credentialsDirectory)) }}{{ fail "worker host paths must be absolute" }}{{ end -}}
{{- if and (empty .Values.controller.stateClaim) (eq .Values.controller.stateStorageClass .Values.storageClass.name) }}{{ fail "CSI controller state must use an existing independent Filesystem StorageClass" }}{{ end -}}
{{- if not (has .Values.storageClass.reclaimPolicy (list "Retain" "Delete")) }}{{ fail "StorageClass reclaimPolicy must be Retain or Delete" }}{{ end -}}
{{- if .Values.failover.enabled -}}
{{- if ne .Values.failover.powerConfirmMillis nil -}}
{{- $confirm := int .Values.failover.powerConfirmMillis -}}
{{- if or (lt $confirm 100) (gt $confirm 60000) }}{{ fail "powerConfirmMillis must be 100..60000" }}{{ end -}}
{{- end -}}
{{- if or (empty .Values.failover.credentialsSecret) (lt (len .Values.failover.nodes) 1) (gt (len .Values.failover.nodes) 64) (lt (int .Values.failover.pollSeconds) 1) (gt (int .Values.failover.pollSeconds) 60) }}{{ fail "failover needs credentials, 1..64 managed workers and a 1..60 second poll interval" }}{{ end -}}
{{- $nodes := dict -}}
{{- $namespaces := .Values.failover.fastPodRecoveryNamespaces -}}
{{- if or (gt (len $namespaces) 32) (ne (len $namespaces) (len (uniq $namespaces))) }}{{ fail "fastPodRecoveryNamespaces must contain up to 32 distinct namespaces" }}{{ end -}}
{{- range $namespaces -}}
{{- if not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$" .) }}{{ fail "invalid fast Pod recovery namespace" }}{{ end -}}
{{- end -}}
{{- range .Values.failover.nodes -}}
{{- if or (not (regexMatch "^[a-z0-9][a-z0-9.-]*$" .name)) (hasKey $nodes .name) (not (regexMatch "^[a-zA-Z0-9._-]+$" .usernameKey)) (not (regexMatch "^[a-zA-Z0-9._-]+$" .passwordKey)) }}{{ fail "failover workers need unique names and Secret keys" }}{{ end -}}
{{- $_ := set $nodes .name true -}}
{{- end -}}
{{- end -}}
{{- end -}}
