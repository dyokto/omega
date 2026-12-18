{{/*
Expand the name of the chart.
*/}}
{{- define "omega.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "omega.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "omega.serverName" -}}
{{ include "omega.fullname" . }}-server
{{- end -}}

{{- define "omega.agentName" -}}
{{ include "omega.fullname" . }}-agent
{{- end -}}

{{- define "omega.image" -}}
{{- $tag := .Values.image.tag | default .Chart.AppVersion -}}
{{ printf "%s:%s" .Values.image.repository $tag }}
{{- end -}}

{{- define "omega.commonLabels" -}}
app.kubernetes.io/name: {{ include "omega.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{- end -}}

{{- define "omega.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{ include "omega.fullname" . }}
{{- else -}}
default
{{- end -}}
{{- end -}}

{{/*
The agent runs under its own ServiceAccount when the Kubernetes workload
attestor is on, so its cluster-wide pod read does not reach the server.
*/}}
{{- define "omega.agentServiceAccountName" -}}
{{- if .Values.agent.k8sWorkloadAttestor.enabled -}}
{{ include "omega.agentName" . }}
{{- else -}}
{{ include "omega.serviceAccountName" . }}
{{- end -}}
{{- end -}}

{{/* Secret that holds the server's serving certificate (tls.crt, tls.key). */}}
{{- define "omega.serverTLSSecretName" -}}
{{- if .Values.server.tls.certManager.enabled -}}
{{ include "omega.serverName" . }}-tls
{{- else -}}
{{ .Values.server.tls.secretName }}
{{- end -}}
{{- end -}}

{{/*
Refuse TLS and client-authentication settings the server or the agent
would reject at startup, or that cannot work together.
*/}}
{{- define "omega.validateTLS" -}}
{{- if .Values.server.enabled -}}
{{- $s := .Values.server -}}
{{- if $s.tls.enabled -}}
{{- if eq (empty $s.tls.secretName) (not $s.tls.certManager.enabled) -}}
{{- fail "server.tls.enabled needs exactly one of server.tls.secretName and server.tls.certManager.enabled" -}}
{{- end -}}
{{- if and $s.tls.certManager.enabled (not $s.tls.certManager.issuerRef.name) -}}
{{- fail "server.tls.certManager.issuerRef.name is required with server.tls.certManager.enabled" -}}
{{- end -}}
{{- if and .Values.agent.enabled (not (hasPrefix "https://" .Values.agent.serverURL)) -}}
{{- fail "server.tls.enabled serves HTTPS only: set agent.serverURL to an https:// URL, or agent.enabled=false" -}}
{{- end -}}
{{- if and .Values.agent.enabled (not (or .Values.agent.tlsSecret .Values.agent.localPDP.enabled)) -}}
{{- fail "with server.tls.enabled the agent needs the CA of the server's certificate, which the chart mounts through agent.tlsSecret or agent.localPDP.tlsSecret: set one, or agent.enabled=false" -}}
{{- end -}}
{{- else if $s.tls.certManager.enabled -}}
{{- fail "server.tls.certManager.enabled needs server.tls.enabled" -}}
{{- end -}}
{{- if and $s.tls.clientCA.secretName (not $s.tls.enabled) -}}
{{- fail "server.tls.clientCA needs server.tls.enabled: client certificates are verified in the TLS handshake" -}}
{{- end -}}
{{- if and $s.requireAuth (not $s.tls.clientCA.secretName) -}}
{{- fail "server.requireAuth needs server.tls.clientCA.secretName: callers are authenticated by their client certificate" -}}
{{- end -}}
{{- if and $s.clientCertOptional (not $s.requireAuth) -}}
{{- fail "server.clientCertOptional needs server.requireAuth: without it the handshake is the only gate on write, issuance and PDP routes" -}}
{{- end -}}
{{- if and $s.agentScopes (not $s.requireAuth) -}}
{{- fail "server.agentScopes needs server.requireAuth: an agent is recognised by its client certificate" -}}
{{- end -}}
{{- if and $s.requireAuth .Values.agent.enabled .Values.agent.k8sWorkloadAttestor.enabled (not $s.agentScopes) -}}
{{- fail "agent.k8sWorkloadAttestor with server.requireAuth needs server.agentScopes: without one, POST /v1/svid issues the agent only its own identity (ADR 0032)" -}}
{{- end -}}
{{- end -}}
{{- end -}}
