import { HttpResponse, http } from 'msw';
import type { LoginRequestDto, MeDto, PolicyCreateRequestDto, PolicyDto } from '../dto';
import {
  MOCK_INVESTIGATION_ID,
  mockAnalystUser,
  mockAssetRelationships,
  mockAuditRecords,
  mockDashboardOverview,
  mockEnrichmentsByEvent,
  mockEnvironmentState,
  mockEvents,
  mockExecutions,
  mockInvestigationGraph,
  mockInvestigationSummary,
  mockNotifications,
  mockPcapByEvent,
  mockPolicies,
  mockRiskAssessment,
  mockSensorHealthRecords,
  mockSensors,
  mockSessions,
} from './data';

export interface MockServerState {
  currentUser: MeDto | null;
  policies: PolicyDto[];
}

export function createMockState(initialUser: MeDto | null = mockAnalystUser): MockServerState {
  return {
    currentUser: initialUser,
    policies: [...mockPolicies],
  };
}

function errorJson(status: number, code: string, message: string) {
  return HttpResponse.json({ error: { code, message } }, { status });
}

export function createHandlers(state: MockServerState = createMockState()) {
  const requireAuth = () => {
    if (!state.currentUser) {
      return errorJson(401, 'unauthorized', 'authentication required');
    }
    return null;
  };

  const requireCsrf = (request: Request) => {
    if (request.headers.get('x-phantom-csrf') !== '1') {
      return errorJson(403, 'csrf_header_missing', 'missing x-phantom-csrf header');
    }
    return null;
  };

  return [
    http.post('/api/v1/auth/login', async ({ request }) => {
      const csrf = requireCsrf(request);
      if (csrf) return csrf;
      const body = (await request.json()) as Partial<LoginRequestDto>;
      if (!body.username || !body.password) {
        return errorJson(401, 'unauthorized', 'invalid username or password');
      }
      state.currentUser = {
        id: mockAnalystUser.id,
        username: body.username,
        role: body.username === 'analyst' ? 'analyst' : 'admin',
      };
      return HttpResponse.json(state.currentUser);
    }),

    http.post('/api/v1/auth/logout', ({ request }) => {
      const csrf = requireCsrf(request);
      if (csrf) return csrf;
      const unauth = requireAuth();
      if (unauth) return unauth;
      state.currentUser = null;
      return new HttpResponse(null, { status: 204 });
    }),

    http.get('/api/v1/me', () => {
      const unauth = requireAuth();
      if (unauth) return unauth;
      return HttpResponse.json(state.currentUser);
    }),

    http.get('/api/v1/dashboard/overview', () => {
      const unauth = requireAuth();
      if (unauth) return unauth;
      return HttpResponse.json(mockDashboardOverview);
    }),

    http.get('/api/v1/sensors', () => {
      const unauth = requireAuth();
      if (unauth) return unauth;
      return HttpResponse.json({ items: mockSensors, next_cursor: null });
    }),

    http.get('/api/v1/sensors/:id/health', ({ params }) => {
      const unauth = requireAuth();
      if (unauth) return unauth;
      const records = mockSensorHealthRecords[String(params.id)] ?? [];
      return HttpResponse.json({ items: records, next_cursor: null });
    }),

    http.get('/api/v1/events', ({ request }) => {
      const unauth = requireAuth();
      if (unauth) return unauth;
      const url = new URL(request.url);
      const eventType = url.searchParams.get('event_type');
      const sensor = url.searchParams.get('sensor');
      const filtered = mockEvents.filter((event) => {
        if (eventType && event.event_type !== eventType) return false;
        if (sensor && event.source.sensor !== sensor) return false;
        return true;
      });
      return HttpResponse.json({ items: filtered, next_cursor: null });
    }),

    http.get('/api/v1/events/:id', ({ params }) => {
      const unauth = requireAuth();
      if (unauth) return unauth;
      const event = mockEvents.find((item) => item.id === params.id);
      if (!event) return errorJson(404, 'not_found', 'event not found');
      return HttpResponse.json(event);
    }),

    http.get('/api/v1/events/:id/enrichments', ({ params }) => {
      const unauth = requireAuth();
      if (unauth) return unauth;
      const event = mockEvents.find((item) => item.id === params.id);
      if (!event) return errorJson(404, 'not_found', 'event not found');
      return HttpResponse.json({
        items: mockEnrichmentsByEvent[event.id] ?? [],
        next_cursor: null,
      });
    }),

    http.get('/api/v1/events/:id/pcap', ({ params }) => {
      const unauth = requireAuth();
      if (unauth) return unauth;
      const event = mockEvents.find((item) => item.id === params.id);
      if (!event) return errorJson(404, 'not_found', 'event not found');
      const pcap = mockPcapByEvent[event.id];
      if (!pcap) return errorJson(404, 'not_found', 'packet capture not found');
      return HttpResponse.json(pcap);
    }),

    http.get('/api/v1/assets', () => {
      const unauth = requireAuth();
      if (unauth) return unauth;
      return HttpResponse.json({ items: mockEnvironmentState.assets, next_cursor: null });
    }),

    http.get('/api/v1/assets/:id/relationships', ({ params }) => {
      const unauth = requireAuth();
      if (unauth) return unauth;
      const items = mockAssetRelationships.filter(
        (rel) => rel.from_asset_id === params.id || rel.to_asset_id === params.id,
      );
      return HttpResponse.json({ items, next_cursor: null });
    }),

    http.get('/api/v1/sessions', () => {
      const unauth = requireAuth();
      if (unauth) return unauth;
      return HttpResponse.json({ items: mockSessions, next_cursor: null });
    }),

    http.get('/api/v1/investigations', () => {
      const unauth = requireAuth();
      if (unauth) return unauth;
      return HttpResponse.json({ items: [mockInvestigationSummary], next_cursor: null });
    }),

    http.get('/api/v1/investigations/:id', ({ params }) => {
      const unauth = requireAuth();
      if (unauth) return unauth;
      if (params.id !== MOCK_INVESTIGATION_ID) {
        return errorJson(404, 'not_found', 'investigation not found');
      }
      return HttpResponse.json(mockInvestigationSummary);
    }),

    http.get('/api/v1/investigations/:id/evidence', ({ params }) => {
      const unauth = requireAuth();
      if (unauth) return unauth;
      if (params.id !== MOCK_INVESTIGATION_ID) {
        return errorJson(404, 'not_found', 'investigation not found');
      }
      return HttpResponse.json({ items: mockEvents, next_cursor: null });
    }),

    http.get('/api/v1/investigations/:id/graph', ({ params }) => {
      const unauth = requireAuth();
      if (unauth) return unauth;
      if (params.id !== MOCK_INVESTIGATION_ID) {
        return errorJson(404, 'not_found', 'investigation not found');
      }
      return HttpResponse.json(mockInvestigationGraph);
    }),

    http.get('/api/v1/investigations/:id/risk', ({ params }) => {
      const unauth = requireAuth();
      if (unauth) return unauth;
      if (params.id !== MOCK_INVESTIGATION_ID) {
        return errorJson(404, 'not_found', 'risk assessment not found');
      }
      return HttpResponse.json(mockRiskAssessment);
    }),

    http.get('/api/v1/policies', () => {
      const unauth = requireAuth();
      if (unauth) return unauth;
      return HttpResponse.json({ items: state.policies, next_cursor: null });
    }),

    http.post('/api/v1/policies', async ({ request }) => {
      const csrf = requireCsrf(request);
      if (csrf) return csrf;
      const unauth = requireAuth();
      if (unauth) return unauth;
      if (state.currentUser?.role !== 'admin') {
        return errorJson(403, 'forbidden', 'admin role required');
      }
      const body = (await request.json()) as PolicyCreateRequestDto;
      if (
        !body.condition?.min_risk_level &&
        body.condition?.min_confidence === undefined &&
        (!body.condition?.requires_event_types || body.condition.requires_event_types.length === 0)
      ) {
        return errorJson(
          400,
          'bad_request',
          'condition must set at least one of min_risk_level, min_confidence, requires_event_types',
        );
      }
      const created: PolicyDto = {
        id:
          body.id ??
          `pol_01JF000000000000000000${String(state.policies.length + 1).padStart(4, '0')}`,
        version: body.id ? 2 : 1,
        name: body.name,
        condition: body.condition,
        action: body.action,
        cooldown_secs: body.cooldown_secs,
        max_executions: body.max_executions,
        enabled: body.enabled,
        created_by: state.currentUser.id,
        created_at: new Date().toISOString(),
      };
      state.policies = [...state.policies, created];
      return HttpResponse.json(created, { status: 201 });
    }),

    http.get('/api/v1/actions', () => {
      const unauth = requireAuth();
      if (unauth) return unauth;
      return HttpResponse.json({ items: mockExecutions, next_cursor: null });
    }),

    http.get('/api/v1/environment', () => {
      const unauth = requireAuth();
      if (unauth) return unauth;
      return HttpResponse.json(mockEnvironmentState);
    }),

    http.get('/api/v1/environment/decoys', () => {
      const unauth = requireAuth();
      if (unauth) return unauth;
      return HttpResponse.json({
        items: mockEnvironmentState.assets.filter((asset) => asset.kind === 'decoy'),
        next_cursor: null,
      });
    }),

    http.get('/api/v1/environment/firewall', () => {
      const unauth = requireAuth();
      if (unauth) return unauth;
      return HttpResponse.json({ items: mockEnvironmentState.firewall, next_cursor: null });
    }),

    http.get('/api/v1/reports', ({ request }) => {
      const unauth = requireAuth();
      if (unauth) return unauth;
      const url = new URL(request.url);
      const requestedId = url.searchParams.get('investigation_id');
      if (requestedId && requestedId !== MOCK_INVESTIGATION_ID) {
        return errorJson(404, 'not_found', 'investigation not found');
      }
      const observedIds = mockEvents.filter((e) => e.evidence_type === 'observed').map((e) => e.id);
      const inferredEvents = mockEvents.filter((e) => e.evidence_type === 'inferred');
      const predictedEvents = mockEvents.filter((e) => e.evidence_type === 'predicted');
      const seenEnrichments = Object.values(mockEnrichmentsByEvent).flat();
      return HttpResponse.json({
        schema_version: '1.0',
        generated_at: new Date().toISOString(),
        investigation: mockInvestigationSummary,
        epistemic_counts: {
          observed: observedIds.length,
          inferred: inferredEvents.length,
          predicted: predictedEvents.length,
        },
        summary_claims: [
          ...(observedIds.length > 0
            ? [
                {
                  id: 'rep-observed',
                  evidence_type: 'observed',
                  claim: `${observedIds.length} observed event(s) recorded across sensor telemetry.`,
                  supporting_event_ids: observedIds,
                },
              ]
            : []),
          ...inferredEvents.map((e) => ({
            id: `rep-inferred-${e.id}`,
            evidence_type: 'inferred',
            claim: e.rule?.name ?? e.event_type,
            supporting_event_ids: [e.id],
            note: 'Rule-based inference derived from underlying observations.',
          })),
          ...predictedEvents.map((e) => ({
            id: `rep-predicted-${e.id}`,
            evidence_type: 'predicted',
            claim: `Model predicted possible tactic: ${typeof e.data.tactic === 'string' ? e.data.tactic : 'follow-on behaviour'}.`,
            supporting_event_ids: [e.id],
            note: 'Model output only — not an observed fact.',
          })),
        ],
        events: mockEvents,
        graph: mockInvestigationGraph,
        risk: mockRiskAssessment,
        enrichments: seenEnrichments,
        executions: mockExecutions.filter((ex) => ex.investigation_id === MOCK_INVESTIGATION_ID),
        sensors: mockSensors,
        quarantined_last_24h: mockDashboardOverview.quarantined_last_24h,
      });
    }),

    http.get('/api/v1/audit', () => {
      const unauth = requireAuth();
      if (unauth) return unauth;
      if (state.currentUser?.role !== 'admin') {
        return errorJson(403, 'forbidden', 'admin role required');
      }
      return HttpResponse.json({ items: mockAuditRecords, next_cursor: null });
    }),

    http.get('/api/v1/notifications', ({ request }) => {
      const unauth = requireAuth();
      if (unauth) return unauth;
      const url = new URL(request.url);
      const afterSeq = Number(url.searchParams.get('after_seq') ?? '0');
      const items = mockNotifications.filter((item) => item.seq > afterSeq);
      const lastSeq = items.length > 0 ? items[items.length - 1].seq : afterSeq;
      return HttpResponse.json({
        items,
        next_cursor: items.length > 0 ? String(lastSeq) : null,
      });
    }),
  ];
}
