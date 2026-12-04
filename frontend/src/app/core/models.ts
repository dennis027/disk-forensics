export type Role = 'SUPER_ADMIN' | 'FORENSIC_ADMIN' | 'LEAD' | 'ANALYST' | 'AUDITOR';

export interface Me {
  id: number; username: string; full_name: string; email: string; role: Role; badge_number: string;
  organization: string; display_timezone: string; permissions: Record<string, boolean> | string[];
}

export interface Page<T> { count: number; next: string | null; previous: string | null; results: T[]; }

export interface Membership { id: string; user: number; username: string; full_name: string; case_role: string; }

export interface Case {
  id: string; case_number: string; title: string; description: string; status: string; classification: string;
  case_type: string; lead: number; lead_name?: string; opened_at: string; closed_at: string | null;
  source_timezone: string; is_demo: boolean; evidence_count?: number; memberships?: Membership[]; my_role?: string;
}

export interface Segment { index: number; filename: string; size: number; sha256: string; }

export interface Evidence {
  id: string; case: string; evidence_number: string; label: string; kind: string; fmt: string; description: string;
  original_filename: string; container_size: number | null; media_size: number | null; sector_size: number;
  source_make: string; source_model: string; source_serial: string; acquired_by: string; acquired_at: string | null;
  acquisition_tool: string; acquisition_method: string; acquisition_notes: string; declared_md5: string;
  declared_sha1: string; declared_sha256: string; container_metadata: Record<string, any>; is_synthetic: boolean;
  integrity_status: string; analysis_status: string; registered_by_name: string; created_at: string;
  segments: Segment[]; latest_media_sha256: string | null;
}

export interface HashRecord {
  id: string; phase: string; scope: string; md5: string; sha1: string; sha256: string; bytes_hashed: number;
  duration_seconds: number | null; reference: string; matches_reference: boolean | null; tool: string; created_at: string;
  computed_by_name?: string;
}

export interface CustodyEvent {
  id: string; seq: number; action: string; occurred_at: string; from_party: string; to_party: string; location: string;
  purpose: string; notes: string; recorded_by_name?: string; recorded_at: string; prev_hash: string; entry_hash: string;
}

export interface Job {
  id: string; case: string; evidence: string | null; evidence_number: string | null; job_type: string; status: string;
  stage: string; progress_done: number; progress_total: number | null; progress_unit: string; params: any; result: any;
  warnings: string[]; error: string; tool_versions: Record<string, string>; created_at: string;
  started_at: string | null; finished_at: string | null; parent: string | null;
}

export interface Volume {
  id: string; evidence: string; index: number; start_sector: number; length_sectors: number; sector_size: number;
  description: string; allocated: boolean; fs_type: string; fs_label: string; fs_serial: string; fs_block_size: number | null;
  status: string; status_detail: string; unallocated_bytes: number | null; deleted_content_support: string;
  offset: number; [k: string]: any;
}

export interface FsEntry {
  id: number; volume: string; meta_addr: number | null; name: string; path: string; parent_path: string;
  extension: string; entry_type: string; size: number; allocated: boolean; deleted: boolean; orphan: boolean;
  hidden: boolean; system: boolean; created: string | null; modified: string | null; accessed: string | null;
  changed: string | null; signature: string; ext_mismatch: boolean; sha256: string; recoverability: string;
  anomalies: string[]; local_time: boolean; streams: { name: string; size: number }[]; [k: string]: any;
}

export interface Recovered {
  id: string; evidence: string; evidence_number: string; volume: string | null; volume_index: number | null;
  method: string; fs_entry: number | null; name: string; original_path: string; image_offset: number | null;
  length: number; file_type: string; extension: string; complete: boolean; validation: string; confidence: string;
  reasons: string[]; md5: string; sha256: string; header_hex: string; created_at: string;
}

export interface Artifact {
  id: number; case: string; evidence: string; evidence_number: string; fs_entry: number | null; artifact_type: string;
  summary: string; primary_ts: string | null; user: string; data: Record<string, any>; locator: Record<string, any>;
  source: number; source_path: string; parser: string; parser_version: string; parse_status: string;
}

export interface TimelineEvent {
  id: number; evidence: string; evidence_number: string; ts: string; ts_original: string; ts_source_format: string;
  ts_kind: string; category: string; description: string; source_type: string; artifact: number | null;
  artifact_type: string | null; fs_entry: number | null; path: string | null; user: string; confidence: string;
  caveats: string[];
}

export interface Suspicious {
  id: string; case: string; evidence: string; evidence_number: string; fs_entry: number | null; recovered: string | null;
  path: string; sha256: string; score: number; assessment: string; result: any; analyst_verdict: string;
  verdict_by_name: string | null; verdict_note: string; reputation: any; created_at: string;
}

export interface Finding {
  id: string; case: string; title: string; description: string; nature: string; severity: string; status: string;
  review_status?: string; author_name?: string; reviewed_by_name?: string | null; references?: any[]; created_at: string;
  [k: string]: any;
}

export interface HexChunk {
  offset: number; length: number; data_b64: string; media_size?: number; size?: number; region?: string;
  volume?: { id: string; index: number; fs_type: string } | null; fs_entry?: { id: number; path: string } | null;
  [k: string]: any;
}
