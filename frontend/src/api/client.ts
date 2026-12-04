import type {
  AssetDto,
  AssetRelationshipDto,
  AuditRecordDto,
  CanonicalEventDto,
  DashboardOverviewDto,
  EnrichmentDto,
  EnvironmentStateDto,
  ErrorBodyDto,
  FirewallStateDto,
  InvestigationGraphDto,
  InvestigationReportDto,
  InvestigationSummaryDto,
  LoginRequestDto,
  MeDto,
  NotificationDto,
  PageDto,
  PcapRefDto,
  PolicyCreateRequestDto,
  PolicyDto,
  PolicyExecutionDto,
  RiskAssessmentDto,
  SensorHealthRecordDto,
  SensorSummaryDto,
  SessionSummaryDto,
} from './dto';

export const API_PREFIX = '/api/v1';
export const CSRF_HEADER = 'x-phantom-csrf';

export class ApiClientError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = 'ApiClientError';
    this.status = status;
    this.code = code;
  }
}

type UnauthorizedListener = () => void;
const unauthorizedListeners = new Set<UnauthorizedListener>();

export function subscribeUnauthorized(listener: UnauthorizedListener): () => void {
  unauthorizedListeners.add(listener);
  return () => {
    unauthorizedListeners.delete(listener);
  };
}

function notifyUnauthorized(): void {
  for (const listener of unauthorizedListeners) {
    listener();
  }
}

export interface RequestOptions {
  method?: 'GET' | 'POST';
  body?: unknown;
  signal?: AbortSignal;
  skipUnauthorizedHandler?: boolean;
}

function buildQuery(params: Record<string, string | number | undefined>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== '') {
      search.set(key, String(value));
    }
  }
  const encoded = search.toString();
  return encoded ? `?${encoded}` : '';
}

export async function apiFetch<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const method = options.method ?? 'GET';
  const headers: Record<string, string> = {
    Accept: 'application/json',
  };

  if (method !== 'GET') {
    headers[CSRF_HEADER] = '1';
  }
  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }

  const response = await fetch(`${API_PREFIX}${path}`, {
    method,
    credentials: 'include',
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    signal: options.signal,
  });

  if (!response.ok) {
    let code = 'unknown_error';
    let message = `Request failed with status ${response.status}`;
    try {
      const parsed = (await response.json()) as Partial<ErrorBodyDto>;
      if (parsed?.error?.code) code = parsed.error.code;
      if (parsed?.error?.message) message = parsed.error.message;
    } catch {
      // Non-JSON error body; keep status fallback.
    }

    if (response.status === 401 && !options.skipUnauthorizedHandler) {
      notifyUnauthorized();
    }
    throw new ApiClientError(response.status, code, message);
  }

  if (response.status === 204) {
    return undefined as T;
  }

  return (await response.json()) as T;
}

export interface EventSearchParams {
  sensor?: string;
  event_type?: string;
  evidence_type?: string;
  session_id?: string;
  asset_id?: string;
  community_id?: string;
  from?: string;
  to?: string;
  cursor?: string;
  limit?: number;
}

export interface PageParams {
  cursor?: string;
  limit?: number;
}

export const apiClient = {
  login(body: LoginRequestDto, signal?: AbortSignal): Promise<MeDto> {
    return apiFetch<MeDto>('/auth/login', {
      method: 'POST',
      body,
      signal,
      skipUnauthorizedHandler: true,
    });
  },

  logout(signal?: AbortSignal): Promise<void> {
    return apiFetch<void>('/auth/logout', { method: 'POST', signal });
  },

  getMe(signal?: AbortSignal): Promise<MeDto> {
    return apiFetch<MeDto>('/me', { signal, skipUnauthorizedHandler: true });
  },

  getDashboardOverview(signal?: AbortSignal): Promise<DashboardOverviewDto> {
    return apiFetch<DashboardOverviewDto>('/dashboard/overview', { signal });
  },

  getSensors(signal?: AbortSignal): Promise<PageDto<SensorSummaryDto>> {
    return apiFetch<PageDto<SensorSummaryDto>>('/sensors', { signal });
  },

  getSensorHealth(
    sensorId: string,
    limit?: number,
    signal?: AbortSignal,
  ): Promise<PageDto<SensorHealthRecordDto>> {
    return apiFetch<PageDto<SensorHealthRecordDto>>(
      `/sensors/${encodeURIComponent(sensorId)}/health${buildQuery({ limit })}`,
      { signal },
    );
  },

  getEvents(
    params: EventSearchParams = {},
    signal?: AbortSignal,
  ): Promise<PageDto<CanonicalEventDto>> {
    return apiFetch<PageDto<CanonicalEventDto>>(`/events${buildQuery({ ...params })}`, { signal });
  },

  getEvent(eventId: string, signal?: AbortSignal): Promise<CanonicalEventDto> {
    return apiFetch<CanonicalEventDto>(`/events/${encodeURIComponent(eventId)}`, { signal });
  },

  getEventEnrichments(eventId: string, signal?: AbortSignal): Promise<PageDto<EnrichmentDto>> {
    return apiFetch<PageDto<EnrichmentDto>>(`/events/${encodeURIComponent(eventId)}/enrichments`, {
      signal,
    });
  },

  async getEventPcap(eventId: string, signal?: AbortSignal): Promise<PcapRefDto | null> {
    try {
      return await apiFetch<PcapRefDto>(`/events/${encodeURIComponent(eventId)}/pcap`, {
        signal,
      });
    } catch (error) {
      if (error instanceof ApiClientError && error.status === 404) {
        return null;
      }
      throw error;
    }
  },

  getAssets(signal?: AbortSignal): Promise<PageDto<AssetDto>> {
    return apiFetch<PageDto<AssetDto>>('/assets', { signal });
  },

  getAssetRelationships(
    assetId: string,
    signal?: AbortSignal,
  ): Promise<PageDto<AssetRelationshipDto>> {
    return apiFetch<PageDto<AssetRelationshipDto>>(
      `/assets/${encodeURIComponent(assetId)}/relationships`,
      { signal },
    );
  },

  getSessions(params: PageParams = {}, signal?: AbortSignal): Promise<PageDto<SessionSummaryDto>> {
    return apiFetch<PageDto<SessionSummaryDto>>(`/sessions${buildQuery({ ...params })}`, {
      signal,
    });
  },

  getInvestigations(
    params: PageParams & { status?: 'open' | 'closed' } = {},
    signal?: AbortSignal,
  ): Promise<PageDto<InvestigationSummaryDto>> {
    return apiFetch<PageDto<InvestigationSummaryDto>>(
      `/investigations${buildQuery({ ...params })}`,
      { signal },
    );
  },

  getInvestigation(id: string, signal?: AbortSignal): Promise<InvestigationSummaryDto> {
    return apiFetch<InvestigationSummaryDto>(`/investigations/${encodeURIComponent(id)}`, {
      signal,
    });
  },

  getInvestigationEvidence(id: string, signal?: AbortSignal): Promise<PageDto<CanonicalEventDto>> {
    return apiFetch<PageDto<CanonicalEventDto>>(
      `/investigations/${encodeURIComponent(id)}/evidence`,
      { signal },
    );
  },

  getInvestigationGraph(id: string, signal?: AbortSignal): Promise<InvestigationGraphDto> {
    return apiFetch<InvestigationGraphDto>(`/investigations/${encodeURIComponent(id)}/graph`, {
      signal,
    });
  },

  async getInvestigationRisk(id: string, signal?: AbortSignal): Promise<RiskAssessmentDto | null> {
    try {
      return await apiFetch<RiskAssessmentDto>(`/investigations/${encodeURIComponent(id)}/risk`, {
        signal,
      });
    } catch (error) {
      if (error instanceof ApiClientError && error.status === 404) {
        return null;
      }
      throw error;
    }
  },

  getPolicies(signal?: AbortSignal): Promise<PageDto<PolicyDto>> {
    return apiFetch<PageDto<PolicyDto>>('/policies', { signal });
  },

  createPolicy(body: PolicyCreateRequestDto, signal?: AbortSignal): Promise<PolicyDto> {
    return apiFetch<PolicyDto>('/policies', {
      method: 'POST',
      body,
      signal,
    });
  },

  getActions(params: PageParams = {}, signal?: AbortSignal): Promise<PageDto<PolicyExecutionDto>> {
    return apiFetch<PageDto<PolicyExecutionDto>>(`/actions${buildQuery({ ...params })}`, {
      signal,
    });
  },

  getEnvironment(signal?: AbortSignal): Promise<EnvironmentStateDto> {
    return apiFetch<EnvironmentStateDto>('/environment', { signal });
  },

  getDecoys(signal?: AbortSignal): Promise<PageDto<AssetDto>> {
    return apiFetch<PageDto<AssetDto>>('/environment/decoys', { signal });
  },

  getFirewall(signal?: AbortSignal): Promise<PageDto<FirewallStateDto>> {
    return apiFetch<PageDto<FirewallStateDto>>('/environment/firewall', { signal });
  },

  getReports(investigationId?: string, signal?: AbortSignal): Promise<InvestigationReportDto> {
    return apiFetch<InvestigationReportDto>(
      `/reports${buildQuery({ investigation_id: investigationId })}`,
      { signal },
    );
  },

  getAudit(params: PageParams = {}, signal?: AbortSignal): Promise<PageDto<AuditRecordDto>> {
    return apiFetch<PageDto<AuditRecordDto>>(`/audit${buildQuery({ ...params })}`, {
      signal,
    });
  },

  getNotifications(
    afterSeq = 0,
    limit?: number,
    signal?: AbortSignal,
  ): Promise<PageDto<NotificationDto>> {
    return apiFetch<PageDto<NotificationDto>>(
      `/notifications${buildQuery({ after_seq: afterSeq, limit })}`,
      { signal },
    );
  },
};
