import { getAccessToken, getRefreshToken, setTokens, clearTokens } from '@/utils/token'
import type { LoginRequest, TokenResponse, User, UserRole } from '@/types/auth'

class ApiClientError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const token = getAccessToken()
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(options.headers as Record<string, string>),
  }
  if (token) {
    headers['Authorization'] = `Bearer ${token}`
  }

  const res = await fetch(path, { ...options, headers })

  if (res.status === 401 && token) {
    const refreshToken = getRefreshToken()
    if (refreshToken) {
      const refreshed = await tryRefresh(refreshToken)
      if (refreshed) {
        headers['Authorization'] = `Bearer ${getAccessToken()}`
        const retry = await fetch(path, { ...options, headers })
        if (!retry.ok) {
          throw new ApiClientError(retry.status, await retry.text())
        }
        return retry.json()
      }
    }
    clearTokens()
    window.location.href = '/login'
    throw new ApiClientError(401, 'Unauthorized')
  }

  if (!res.ok) {
    throw new ApiClientError(res.status, await res.text())
  }

  return res.json()
}

async function tryRefresh(refresh: string): Promise<boolean> {
  try {
    const res = await fetch('/api/v1/auth/refresh', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refresh_token: refresh }),
    })
    if (!res.ok) return false
    const data: TokenResponse = await res.json()
    setTokens(data.access_token, data.refresh_token)
    return true
  } catch {
    return false
  }
}

export function login(data: LoginRequest): Promise<TokenResponse> {
  return request<TokenResponse>('/api/v1/auth/login', {
    method: 'POST',
    body: JSON.stringify(data),
  })
}

export function refreshToken(token: string): Promise<TokenResponse> {
  return request<TokenResponse>('/api/v1/auth/refresh', {
    method: 'POST',
    body: JSON.stringify({ refresh_token: token }),
  })
}

export function logout(): Promise<void> {
  const refreshToken = getRefreshToken()
  return request<void>('/api/v1/auth/logout', {
    method: 'POST',
    body: JSON.stringify({ refresh_token: refreshToken }),
  })
}

export function getCurrentUser(): Promise<User> {
  return request<User>('/api/v1/auth/me')
}

export interface ProfileUpdate {
  full_name?: string
  email?: string
  username?: string
  current_password?: string
  new_password?: string
}

export function updateProfile(data: ProfileUpdate): Promise<User> {
  return request<User>('/api/v1/auth/me', {
    method: 'PUT',
    body: JSON.stringify(data),
  })
}

export function getUsers(): Promise<User[]> {
  return request<{ users: User[] }>('/api/v1/users').then((r) => r.users)
}

export interface CreateUserRequest {
  email: string
  username: string
  password: string
  full_name?: string
  role: UserRole
  is_active?: boolean
}

export function createUser(data: CreateUserRequest): Promise<User> {
  return request<User>('/api/v1/users', {
    method: 'POST',
    body: JSON.stringify(data),
  })
}

export function deactivateUser(userId: string): Promise<{ message: string }> {
  return request<{ message: string }>(`/api/v1/users/${encodeURIComponent(userId)}`, {
    method: 'DELETE',
  })
}

// ---- Detection API ----

export interface DetectionRule {
  id: string
  rule_id: string
  name: string
  description: string | null
  severity: string
  status: string
  author: string | null
  version: number
  category: string | null
  yaml_content: string | null
  mitre_techniques: string | null
  tags: string | null
  risk_score: number | null
  false_positives: string | null
  enabled: boolean
  created_at: string
  updated_at: string
}

export interface DetectionListResponse {
  items: DetectionRule[]
  total: number
  page: number
  size: number
}

export interface DetectionTestResult {
  rule_id: string
  expected: string
  actual: string
  passed: boolean
  details: string | null
}

export function getDetections(params?: Record<string, string>): Promise<DetectionListResponse> {
  const qs = params ? '?' + new URLSearchParams(params).toString() : ''
  return request<DetectionListResponse>(`/api/v1/detections/${qs}`)
}

export function getDetection(ruleId: string): Promise<DetectionRule> {
  return request<DetectionRule>(`/api/v1/detections/${ruleId}`)
}

export function createDetection(data: Partial<DetectionRule>): Promise<DetectionRule> {
  return request<DetectionRule>('/api/v1/detections/', {
    method: 'POST',
    body: JSON.stringify(data),
  })
}

export function updateDetection(
  ruleId: string,
  data: Partial<DetectionRule>,
): Promise<DetectionRule> {
  return request<DetectionRule>(`/api/v1/detections/${ruleId}`, {
    method: 'PUT',
    body: JSON.stringify(data),
  })
}

export function updateDetectionStatus(ruleId: string, status: string): Promise<DetectionRule> {
  return request<DetectionRule>(`/api/v1/detections/${ruleId}/status`, {
    method: 'PATCH',
    body: JSON.stringify({ status }),
  })
}

export function testDetection(ruleId: string): Promise<DetectionTestResult[]> {
  return request<DetectionTestResult[]>(`/api/v1/detections/${ruleId}/test`, {
    method: 'POST',
  })
}

// ---- Alert API ----

export interface Alert {
  id: string
  rule_id: string
  event_id: string
  title: string
  description: string | null
  severity: string
  risk_score: number
  status: string
  source: string | null
  hostname: string | null
  username: string | null
  source_ip: string | null
  destination_ip: string | null
  confidence: number
  mitre_tactic: string | null
  mitre_technique: string | null
  assigned_to: string | null
  created_at: string
  updated_at: string
}

export interface AlertListResponse {
  items: Alert[]
  total: number
  page: number
  size: number
}

export function getAlerts(params?: Record<string, string>): Promise<AlertListResponse> {
  const qs = params ? '?' + new URLSearchParams(params).toString() : ''
  return request<AlertListResponse>(`/api/v1/alerts/${qs}`)
}

export function getAlert(id: string): Promise<Alert> {
  return request<Alert>(`/api/v1/alerts/${id}`)
}

export function updateAlert(id: string, data: Partial<Alert>): Promise<Alert> {
  return request<Alert>(`/api/v1/alerts/${id}`, {
    method: 'PATCH',
    body: JSON.stringify(data),
  })
}

export function assignAlert(id: string, userId: string): Promise<Alert> {
  return request<Alert>(`/api/v1/alerts/${id}/assign`, {
    method: 'POST',
    body: JSON.stringify({ assigned_to: userId }),
  })
}

export function escalateAlert(id: string): Promise<Alert> {
  return request<Alert>(`/api/v1/alerts/${id}/escalate`, {
    method: 'POST',
    body: JSON.stringify({}),
  })
}

// ---- Incident API ----

export interface Incident {
  id: string
  incident_number: number
  title: string
  description: string | null
  severity: string
  risk_score: number
  risk_class: string
  risk_factors: Record<string, number> | null
  status: string
  category: string | null
  assigned_to: string | null
  source: string
  confidence: number
  containment_status: string
  eradication_status: string
  recovery_status: string
  alert_count: number
  created_at: string
  updated_at: string
  resolved_at: string | null
}

export interface IncidentListResponse {
  items: Incident[]
  total: number
  page: number
  size: number
}

export interface TimelineEntry {
  ts: string
  kind: string
  title: string
  detail: string | null
  alert_id: string | null
  event_id: string | null
}

export interface AttackGraphNode {
  id: string
  type: string
  label: string
  properties: Record<string, unknown>
}

export interface AttackGraphEdge {
  source: string
  target: string
  relationship: string
}

export function getIncidents(params?: Record<string, string>): Promise<IncidentListResponse> {
  const qs = params ? '?' + new URLSearchParams(params).toString() : ''
  return request<IncidentListResponse>(`/api/v1/incidents/${qs}`)
}

export function getIncident(id: string): Promise<Incident> {
  return request<Incident>(`/api/v1/incidents/${id}`)
}

export function updateIncident(id: string, data: Partial<Incident>): Promise<Incident> {
  return request<Incident>(`/api/v1/incidents/${id}`, {
    method: 'PATCH',
    body: JSON.stringify(data),
  })
}

export function assignIncident(id: string, userId: string): Promise<Incident> {
  return request<Incident>(`/api/v1/incidents/${id}/assign`, {
    method: 'POST',
    body: JSON.stringify({ assigned_to: userId }),
  })
}

export function closeIncident(id: string, reason?: string): Promise<Incident> {
  return request<Incident>(`/api/v1/incidents/${id}/close`, {
    method: 'POST',
    body: JSON.stringify({ reason: reason || null }),
  })
}

export function getIncidentTimeline(id: string): Promise<{ items: TimelineEntry[] }> {
  return request<{ items: TimelineEntry[] }>(`/api/v1/incidents/${id}/timeline`)
}

export function getIncidentAttackGraph(id: string): Promise<{
  nodes: AttackGraphNode[]
  edges: AttackGraphEdge[]
}> {
  return request<{ nodes: AttackGraphNode[]; edges: AttackGraphEdge[] }>(
    `/api/v1/incidents/${id}/attack-graph`,
  )
}

// ---- IOC API ----

export interface Ioc {
  id: string
  type: string
  value: string
  source: string
  confidence: number
  severity: string
  first_seen: string
  last_seen: string
  malware_family: string | null
  threat_actor: string | null
  tags: string[] | null
  description: string | null
  is_malicious: boolean
  created_at: string
}

export interface IocListResponse {
  items: Ioc[]
  total: number
  page: number
  size: number
}

export interface RelatedAlertRef {
  id: string
  title: string
  rule_id: string
  severity: string
  risk_score: number
  hostname: string | null
  username: string | null
  created_at: string
}

export interface RelatedIncidentRef {
  id: string
  incident_number: number
  title: string
  risk_score: number
  status: string
}

export interface IocTimelineEntry {
  ts: string
  kind: string
  title: string
  detail: string | null
  alert_id: string | null
  incident_id: string | null
  source: string | null
}

export interface IocDetail extends Ioc {
  related_alerts: RelatedAlertRef[]
  related_incidents: RelatedIncidentRef[]
  related_hosts: string[]
  timeline: IocTimelineEntry[]
}

export function getIocs(params?: Record<string, string>): Promise<IocListResponse> {
  const qs = params ? '?' + new URLSearchParams(params).toString() : ''
  return request<IocListResponse>(`/api/v1/iocs/${qs}`)
}

export function getIoc(id: string): Promise<IocDetail> {
  return request<IocDetail>(`/api/v1/iocs/${id}`)
}

export function createIoc(data: Record<string, unknown>): Promise<Ioc> {
  return request<Ioc>('/api/v1/iocs/', {
    method: 'POST',
    body: JSON.stringify(data),
  })
}

export function enrichIoc(type: string, value: string): Promise<Ioc> {
  return request<Ioc>('/api/v1/iocs/enrich', {
    method: 'POST',
    body: JSON.stringify({ type, value }),
  })
}

// ---- MITRE API ----

export interface MitreTactic {
  id: string
  name: string
  description: string | null
  technique_count: number
  sub_technique_count: number
  detection_count: number
  alert_count: number
  incident_count: number
  coverage_percentage: number
}

export interface MitreSubTechnique {
  id: string
  name: string
  description: string | null
  detection_count: number
  alert_count: number
  incident_count: number
}

export interface MitreTechnique {
  id: string
  name: string
  description: string | null
  tactic_id: string
  detection_count: number
  alert_count: number
  incident_count: number
  sub_techniques: MitreSubTechnique[]
}

export interface MitreDetectionRef {
  id: string
  rule_id: string
  name: string
  severity: string
  enabled: boolean
}

export interface MitreAlertRef {
  id: string
  title: string
  severity: string
  risk_score: number
  created_at: string
}

export interface MitreIncidentRef {
  id: string
  incident_number: number
  title: string
  risk_score: number
  status: string
}

export interface MitreTechniqueDetail extends MitreTechnique {
  detections: MitreDetectionRef[]
  alerts: MitreAlertRef[]
  incidents: MitreIncidentRef[]
}

export interface TacticCoverage {
  tactic_id: string
  tactic_name: string
  selected: number
  covered: number
  coverage_percentage: number
}

export interface MitreCoverage {
  coverage_percentage: number
  covered_techniques: number
  selected_techniques: number
  covered: string[]
  selected: string[]
  by_tactic: TacticCoverage[]
}

export function getMitreTactics(): Promise<{ items: MitreTactic[]; total: number }> {
  return request<{ items: MitreTactic[]; total: number }>('/api/v1/mitre/tactics')
}

export function getMitreTechniques(tacticId?: string): Promise<{
  items: MitreTechnique[]
  total: number
}> {
  const qs = tacticId ? `?tactic_id=${encodeURIComponent(tacticId)}` : ''
  return request<{ items: MitreTechnique[]; total: number }>(`/api/v1/mitre/techniques${qs}`)
}

export function getMitreTechnique(techniqueId: string): Promise<MitreTechniqueDetail> {
  return request<MitreTechniqueDetail>(
    `/api/v1/mitre/techniques/${encodeURIComponent(techniqueId)}`,
  )
}

export function getMitreCoverage(): Promise<MitreCoverage> {
  return request<MitreCoverage>('/api/v1/mitre/coverage')
}

// ---------------------------------------------------------------------------
// Threat Hunting
// ---------------------------------------------------------------------------

export interface HuntResult {
  id: string | null
  timestamp: string | null
  host: string | null
  user: string | null
  source_ip: string | null
  event_type: string | null
  process: string | null
  command: string | null
  severity: string | null
}

export interface HuntQueryResponse {
  query: string
  items: HuntResult[]
  total: number
  page: number
  size: number
}

export interface SavedHunt {
  id: string
  name: string
  description: string | null
  query: string
  created_by: string
  created_at: string
  updated_at: string
}

export interface HuntHistoryEntry {
  id: string
  query: string
  result_count: number
  executed_by: string | null
  created_at: string
}

export interface EventDetail {
  id: string
  timestamp: string
  event_type: string
  source: string
  hostname: string | null
  source_ip: string | null
  destination_ip: string | null
  source_port: number | null
  destination_port: number | null
  username: string | null
  process_name: string | null
  process_command_line: string | null
  parent_process: string | null
  file_hash: string | null
  domain: string | null
  url: string | null
  action: string | null
  status: string | null
  severity: string | null
  is_simulated: boolean
  created_at: string
}

export function runHunt(body: {
  query: string
  page?: number
  size?: number
}): Promise<HuntQueryResponse> {
  return request<HuntQueryResponse>('/api/v1/hunt/query', {
    method: 'POST',
    body: JSON.stringify(body),
  })
}

export function getHuntHistory(limit?: number): Promise<{ items: HuntHistoryEntry[] }> {
  const qs = limit ? `?limit=${limit}` : ''
  return request<{ items: HuntHistoryEntry[] }>(`/api/v1/hunt/history${qs}`)
}

export function saveHunt(body: {
  name: string
  description?: string
  query: string
}): Promise<SavedHunt> {
  return request<SavedHunt>('/api/v1/hunt/save', {
    method: 'POST',
    body: JSON.stringify(body),
  })
}

export function getSavedHunts(): Promise<{ items: SavedHunt[] }> {
  return request<{ items: SavedHunt[] }>('/api/v1/hunt/saved')
}

export function deleteSavedHunt(id: string): Promise<void> {
  return request<void>(`/api/v1/hunt/saved/${encodeURIComponent(id)}`, { method: 'DELETE' })
}

export function createDetectionFromHunt(
  id: string,
  body: {
    name?: string
    severity?: string
    category?: string
    mitre_tactic?: string
    mitre_techniques?: string[]
  },
): Promise<DetectionRule> {
  return request<DetectionRule>(`/api/v1/hunt/saved/${encodeURIComponent(id)}/create-detection`, {
    method: 'POST',
    body: JSON.stringify(body),
  })
}

export function getEvent(eventId: string): Promise<EventDetail> {
  return request<EventDetail>(`/api/v1/events/${encodeURIComponent(eventId)}`)
}

async function fetchBlob(path: string, options: RequestInit = {}): Promise<Blob> {
  const token = getAccessToken()
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(options.headers as Record<string, string>),
  }
  if (token) {
    headers['Authorization'] = `Bearer ${token}`
  }
  const res = await fetch(path, { ...options, headers })
  if (!res.ok) {
    throw new ApiClientError(res.status, await res.text())
  }
  return res.blob()
}

export function runHuntExport(query: string, format: 'csv' | 'json'): Promise<Blob> {
  return fetchBlob('/api/v1/hunt/query', {
    method: 'POST',
    body: JSON.stringify({ query, format }),
  })
}

// ---------------------------------------------------------------------------
// AI-assisted investigation
// ---------------------------------------------------------------------------

export interface AiEvidence {
  type: string
  id: string | null
  label: string
  classification: 'OBSERVED' | 'INFERRED' | 'RECOMMENDED'
  description: string
}

export interface AiTimelineEntry {
  ts: string | null
  kind: 'event' | 'alert'
  title: string
  event_id: string | null
  alert_id: string | null
  description: string
}

export interface AiMitreFinding {
  tactic: string
  technique: string
  name: string
  classification: string
}

export interface AiAttackPathStep {
  step: number
  description: string
  classification: string
}

export interface AiRecommendedAction {
  action: string
  classification: string
}

export interface AiAnalysisResult {
  summary: string
  severity_assessment: string
  timeline: AiTimelineEntry[]
  evidence: AiEvidence[]
  mitre_analysis: AiMitreFinding[]
  possible_attack_path: AiAttackPathStep[]
  recommended_actions: AiRecommendedAction[]
  confidence: number
}

export interface EvidenceRef {
  type: string
  id: string | null
}

export interface AiAnalysis {
  id: string
  analysis_type: 'incident' | 'alert' | 'hunt_suggestions'
  incident_id: string | null
  alert_id: string | null
  provider: string
  model: string
  confidence: number
  generated_at: string
  result: AiAnalysisResult
  evidence_refs: EvidenceRef[]
  fallback: boolean
  created_by: string | null
  created_at: string
}

export function investigateIncident(incidentId: string): Promise<AiAnalysis> {
  return request<AiAnalysis>(`/api/v1/ai/investigate/${encodeURIComponent(incidentId)}`, {
    method: 'POST',
  })
}

export function explainAlert(alertId: string): Promise<AiAnalysis> {
  return request<AiAnalysis>(`/api/v1/ai/explain-alert/${encodeURIComponent(alertId)}`, {
    method: 'POST',
  })
}

export function getAiHuntSuggestions(): Promise<AiAnalysis> {
  return request<AiAnalysis>('/api/v1/ai/hunt-suggestions', { method: 'POST' })
}

// ---------------------------------------------------------------------------
// Controlled response automation
// ---------------------------------------------------------------------------

export type ResponseActionType =
  | 'BLOCK_IP'
  | 'DISABLE_USER'
  | 'ISOLATE_HOST'
  | 'RESET_PASSWORD'
  | 'CREATE_TICKET'
  | 'SEND_NOTIFICATION'
  | 'ADD_IOC_BLOCKLIST'

export type ResponseActionStatus =
  'REQUESTED' | 'APPROVED' | 'REJECTED' | 'EXECUTED' | 'FAILED' | 'CANCELLED'

export interface ResponseAction {
  id: string
  incident_id: string
  action_type: ResponseActionType
  target: string
  parameters: Record<string, unknown> | null
  status: ResponseActionStatus
  requested_by: string | null
  approved_by: string | null
  created_at: string
  executed_at: string | null
  result: Record<string, unknown> | null
  simulation_mode: boolean
}

export interface ResponseActionListResponse {
  items: ResponseAction[]
  total: number
}

export interface AuditLogEntry {
  id: string
  incident_id: string | null
  action: string
  entity_type: string
  entity_id: string | null
  user_id: string | null
  details: Record<string, unknown> | null
  success: boolean
  created_at: string
}

export function getResponseActions(incidentId?: string): Promise<ResponseActionListResponse> {
  const qs = incidentId ? `?incident_id=${encodeURIComponent(incidentId)}` : ''
  return request<ResponseActionListResponse>(`/api/v1/response/actions${qs}`)
}

export function requestResponseAction(data: {
  incident_id: string
  action_type: ResponseActionType
  target: string
  parameters?: Record<string, unknown>
  simulation_mode?: boolean
}): Promise<ResponseAction> {
  return request<ResponseAction>('/api/v1/response/actions', {
    method: 'POST',
    body: JSON.stringify(data),
  })
}

export function approveResponseAction(id: string): Promise<ResponseAction> {
  return request<ResponseAction>(`/api/v1/response/actions/${encodeURIComponent(id)}/approve`, {
    method: 'POST',
  })
}

export function rejectResponseAction(id: string, reason?: string): Promise<ResponseAction> {
  return request<ResponseAction>(`/api/v1/response/actions/${encodeURIComponent(id)}/reject`, {
    method: 'POST',
    body: JSON.stringify({ reason: reason || '' }),
  })
}

export function executeResponseAction(id: string): Promise<ResponseAction> {
  return request<ResponseAction>(`/api/v1/response/actions/${encodeURIComponent(id)}/execute`, {
    method: 'POST',
  })
}

export function getAuditLogs(incidentId?: string, limit?: number): Promise<AuditLogEntry[]> {
  const params = new URLSearchParams()
  if (incidentId) params.set('incident_id', incidentId)
  if (limit) params.set('limit', String(limit))
  const qs = params.toString() ? `?${params.toString()}` : ''
  return request<AuditLogEntry[]>(`/api/v1/response/audit${qs}`)
}

// ---------------------------------------------------------------------------
// Intelligence
// ---------------------------------------------------------------------------

export interface ThreatIntelVerdict {
  source: string
  is_malicious: boolean | null
  confidence: number | null
  severity: string | null
  malware_family: string | null
  threat_actor: string | null
  tags: string[]
  description: string | null
  category: string | null
}

export function lookupThreatIntel(type: string, value: string): Promise<ThreatIntelVerdict | null> {
  const qs = new URLSearchParams({ type, value }).toString()
  return request<ThreatIntelVerdict | null>(`/api/v1/intelligence/lookup?${qs}`)
}

export interface ThreatIntelReport {
  ioc_type: string
  value: string
  is_malicious: boolean
  malicious_count: number
  total_count: number
  verdicts: ThreatIntelVerdict[]
}

export function getThreatIntelReport(type: string, value: string): Promise<ThreatIntelReport> {
  const qs = new URLSearchParams({ type, value }).toString()
  return request<ThreatIntelReport>(`/api/v1/intelligence/report?${qs}`)
}

// ---- Settings API ----

export interface PlatformSetting {
  key: string
  value: string
  updated_at: string
}

export function getSettings(): Promise<PlatformSetting[]> {
  return request<PlatformSetting[]>('/api/v1/settings')
}

export function updateSetting(key: string, value: string): Promise<PlatformSetting> {
  return request<PlatformSetting>(`/api/v1/settings/${encodeURIComponent(key)}`, {
    method: 'PUT',
    body: JSON.stringify({ value }),
  })
}
