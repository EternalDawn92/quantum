import axios from 'axios';
import { auth } from './firebase';

export interface ScanResponse {
  scan_id: string;
  target: string;
  risk_score: number;
  finding_count: number;
  critical_count: number;
  high_count: number;
  report_url?: string;
  status: string;
}

export interface ScanListItem {
  scan_id: string;
  target: string;
  scan_time: string;
  risk_score: number;
  finding_count: number;
  critical_count: number;
  status: string;
}

export interface Finding {
  id: string;
  algorithm: string;
  severity: string;
  category: string;
  description: string;
  remediation: string;
  replacement?: string;
  sama_controls: string[];
  nca_controls: string[];
  sama_violation_text: string;
  nca_violation_text: string;
  raw_data?: Record<string, unknown>;
}

export interface ScanDetail extends ScanResponse {
  findings: Finding[];
  scan_time: string;
  report_url?: string;
}

const api = axios.create({
  baseURL: process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000',
});

api.interceptors.request.use(async (config) => {
  const user = auth?.currentUser;
  if (user) {
    const token = await user.getIdToken();
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

export const scanDomain = (target: string, generateReport: boolean): Promise<ScanResponse> =>
  api.post<ScanResponse>('/scan', { target, generate_report: generateReport }).then((r) => r.data);

export const getScans = (): Promise<ScanListItem[]> =>
  api.get<{ scans: ScanListItem[] }>('/scans').then((r) => r.data.scans);

export const getScan = (scanId: string): Promise<ScanDetail> =>
  api.get<ScanDetail>(`/scan/${scanId}`).then((r) => r.data);

export const rescan = (target: string): Promise<ScanResponse> =>
  api.post<ScanResponse>('/scan', { target, generate_report: false }).then((r) => r.data);

export const generateReport = (target: string): Promise<ScanResponse> =>
  api.post<ScanResponse>('/scan', { target, generate_report: true }).then((r) => r.data);

export interface VerifyResponse {
  verified: boolean;
  target?: string;
  scan_time?: string;
  risk_score?: number;
  finding_count?: number;
  critical_count?: number;
  generated_by?: string;
  report_valid?: boolean;
  message?: string;
}

export interface MigrationPhase {
  phase_number: number;
  name: string;
  target_component: string;
  description: string;
  actions: string[];
  algorithms_addressed: string[];
  sama_controls: string[];
  nca_controls: string[];
  effort: string;
  risk: string;
  downtime_required: boolean;
  estimated_weeks: number;
  depends_on: number[];
  verification_commands: string[];
  rollback_procedure: string;
}

export interface PlaybookData {
  bank_domain: string;
  detected_stack: string;
  stack_confidence: string;
  phases: MigrationPhase[];
  findings_addressed: string[];
  sama_controls_remediated: string[];
  nca_controls_remediated: string[];
  total_estimated_weeks: number;
  generated_at: string;
}

export const getPlaybook = (scanId: string): Promise<PlaybookData> =>
  api.get<PlaybookData>(`/scan/${scanId}/playbook`).then((r) => r.data);

export const verifyReport = (hash: string): Promise<VerifyResponse> =>
  axios
    .get<VerifyResponse>(
      `${process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000'}/verify/${hash}`
    )
    .then((r) => r.data)
    .catch((err) => {
      if (err.response?.status === 404) {
        return { verified: false, message: 'Report not found or invalid' } as VerifyResponse;
      }
      throw err;
    });

export interface AdminScan {
  scan_id: string;
  target: string;
  scan_time: string;
  risk_score: number;
  finding_count: number;
  critical_count: number;
  high_count?: number;
  scan_hash?: string;
  email: string | null;
  guest: boolean;
}

/** Every user's scans, newest first. Admin accounts only (403 otherwise). */
export const getAdminScans = (limit = 1000): Promise<AdminScan[]> =>
  api.get<{ scans: AdminScan[] }>('/admin/scans', { params: { limit } }).then((r) => r.data.scans);
