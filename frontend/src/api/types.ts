// Shared TypeScript types — mirror the backend Pydantic schemas exactly.

export type RiskLevel = 'low' | 'moderate' | 'high' | 'insufficient_evidence'
export type Severity  = 'low' | 'medium' | 'high'
export type IndicatorCategory =
  | 'urgency' | 'credential_request' | 'payment_request'
  | 'impersonation' | 'suspicious_url' | 'threat'
  | 'job_scam' | 'prize_scam' | 'rental_scam' | 'unusual_sender' | 'other'

export interface Indicator {
  category: IndicatorCategory
  severity: Severity
  evidence: string
  explanation: string
}

export interface UrlResult {
  url: string
  domain: string
  reputation_status: 'known_threat' | 'not_on_list' | 'not_checked' | 'check_unavailable'
  structural_warnings: string[]
  threat_types: string[]
}

export interface Highlight {
  start: number
  end: number
  category: IndicatorCategory
  severity: Severity
  explanation: string
}

export interface AnalysisResponse {
  risk_level: RiskLevel
  risk_score: number
  confidence: string
  summary: string
  indicators: Indicator[]
  urls: UrlResult[]
  recommended_actions: string[]
  limitations: string[]
  highlights: Highlight[]
}

export interface ImageAnalysisResult {
  extracted_text: string
  char_count: number
  ocr_confidence: string
  analysis: AnalysisResponse
}

export interface HistoryItem {
  id: number
  input_preview: string
  risk_level: RiskLevel
  risk_score: number
  created_at: number
}
