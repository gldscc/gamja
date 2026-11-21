{{- define "control-plane.name" -}}
{{- default (printf "%s-control" (.Release.Name | trunc 49 | trimSuffix "-")) .Values.fullnameOverride -}}
{{- end -}}

{{- define "control-plane.selector" -}}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: control-plane
{{- end -}}
