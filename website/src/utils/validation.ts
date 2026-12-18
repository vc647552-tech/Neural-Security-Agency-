// Validation helpers strictly synchronized with firebase-blueprint.json

export const SAFE_ID_PATTERN = /^[a-zA-Z0-9_-]+$/;
export const SHA256_PREFIX_PATTERN = /^[a-f0-9]+$/;
export const EMAIL_PATTERN = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;

export const ALLOWED_REPORT_PLATFORMS = [
  'Linux x86_64',
  'Windows x64',
  'macOS ARM64/x64',
  'Browser Lab',
] as const;

export const ALLOWED_INQUIRY_PLATFORMS = [
  'Linux x86_64',
  'Windows x64',
  'macOS',
  'Multi-Platform C17',
] as const;

export type ReportPlatform = (typeof ALLOWED_REPORT_PLATFORMS)[number];
export type InquiryPlatform = (typeof ALLOWED_INQUIRY_PLATFORMS)[number];

export interface ReportDraft {
  sampleName: string;
  platform: ReportPlatform;
  verdict: 'CLEAN' | 'SUSPICIOUS' | 'MALICIOUS';
  riskScore: number;
  entropy: number;
  sha256Prefix: string;
  notes: string;
  visibility: 'public' | 'private';
}

export interface InquiryDraft {
  organization: string;
  contactEmail: string;
  targetPlatform: InquiryPlatform;
  scopeSummary: string;
}

export function generateSafeDocId(prefix: string): string {
  const cleanPrefix = prefix.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 24) || 'doc';
  const rand = Math.random().toString(36).slice(2, 10);
  return `${cleanPrefix}_${Date.now()}_${rand}`;
}

export function validateReportDraft(draft: ReportDraft): {
  valid: boolean;
  error?: string;
  sanitized: ReportDraft;
} {
  const sampleName = draft.sampleName.trim().slice(0, 120);
  const notes = draft.notes.trim().slice(0, 500);
  const sha256Prefix = draft.sha256Prefix.trim().toLowerCase().slice(0, 64);
  const riskScore = Number(Math.max(0, Math.min(100, draft.riskScore)).toFixed(2));
  const entropy = Number(Math.max(0, Math.min(8, draft.entropy)).toFixed(4));

  if (sampleName.length < 1) {
    return {
      valid: false,
      error: 'Sample filename is required (1-120 characters).',
      sanitized: { ...draft, sampleName, notes, sha256Prefix, riskScore, entropy },
    };
  }
  if (notes.length < 3) {
    return {
      valid: false,
      error: 'Verification notes must be at least 3 characters.',
      sanitized: { ...draft, sampleName, notes, sha256Prefix, riskScore, entropy },
    };
  }
  if (sha256Prefix.length < 16 || !SHA256_PREFIX_PATTERN.test(sha256Prefix)) {
    return {
      valid: false,
      error: 'SHA-256 digest must contain 16 to 64 lowercase hexadecimal characters.',
      sanitized: { ...draft, sampleName, notes, sha256Prefix, riskScore, entropy },
    };
  }

  return {
    valid: true,
    sanitized: {
      sampleName,
      platform: draft.platform,
      verdict: draft.verdict,
      riskScore,
      entropy,
      sha256Prefix,
      notes,
      visibility: draft.visibility,
    },
  };
}

export function validateInquiryDraft(draft: InquiryDraft): {
  valid: boolean;
  error?: string;
  sanitized: InquiryDraft;
} {
  const organization = draft.organization.trim().slice(0, 120);
  const contactEmail = draft.contactEmail.trim().slice(0, 120);
  const scopeSummary = draft.scopeSummary.trim().slice(0, 1000);

  if (organization.length < 2) {
    return {
      valid: false,
      error: 'Organization name must be at least 2 characters.',
      sanitized: { ...draft, organization, contactEmail, scopeSummary },
    };
  }
  if (contactEmail.length < 5 || !EMAIL_PATTERN.test(contactEmail)) {
    return {
      valid: false,
      error: 'Please enter a valid contact email address.',
      sanitized: { ...draft, organization, contactEmail, scopeSummary },
    };
  }
  if (scopeSummary.length < 10) {
    return {
      valid: false,
      error: 'Deployment or security scope summary must be at least 10 characters.',
      sanitized: { ...draft, organization, contactEmail, scopeSummary },
    };
  }

  return {
    valid: true,
    sanitized: {
      organization,
      contactEmail,
      targetPlatform: draft.targetPlatform,
      scopeSummary,
    },
  };
}
