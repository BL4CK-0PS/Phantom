import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ApiClientError, apiClient, type EventSearchParams } from './client';
import type { LoginRequestDto, PolicyCreateRequestDto } from './dto';
import {
  mapAssetRelationship,
  mapAuditRecord,
  mapDashboardOverview,
  mapEnrichment,
  mapEvent,
  mapFirewallState,
  mapInvestigationReport,
  mapInvestigationSummary,
  mapPcapRef,
  mapPolicy,
  mapPolicyExecution,
  mapRiskAssessment,
  mapSensor,
  mapAsset,
  mapMe,
} from './mappers';

export const queryKeys = {
  me: ['me'] as const,
  dashboard: ['dashboard'] as const,
  sensors: ['sensors'] as const,
  sensorHealth: (sensorId: string) => ['sensorHealth', sensorId] as const,
  events: (params?: EventSearchParams) => ['events', params ?? {}] as const,
  event: (eventId: string) => ['event', eventId] as const,
  eventEnrichments: (eventId: string) => ['eventEnrichments', eventId] as const,
  eventPcap: (eventId: string) => ['eventPcap', eventId] as const,
  investigations: (status?: 'open' | 'closed') => ['investigations', status ?? 'all'] as const,
  investigation: (id: string) => ['investigation', id] as const,
  investigationEvidence: (id: string) => ['investigation', id, 'evidence'] as const,
  investigationGraph: (id: string) => ['investigation', id, 'graph'] as const,
  investigationRisk: (id: string) => ['investigation', id, 'risk'] as const,
  environment: ['environment'] as const,
  assetRelationships: (assetId: string) => ['assetRelationships', assetId] as const,
  policies: ['policies'] as const,
  actions: ['actions'] as const,
  reports: (investigationId?: string) => ['reports', investigationId ?? 'latest'] as const,
  audit: ['audit'] as const,
};

export function useMe(enabled = true) {
  return useQuery({
    queryKey: queryKeys.me,
    queryFn: async ({ signal }) => {
      try {
        return mapMe(await apiClient.getMe(signal));
      } catch (error) {
        if (error instanceof ApiClientError && error.status === 401) {
          return null;
        }
        throw error;
      }
    },
    enabled,
    retry: false,
  });
}

export function useLogin() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async (body: LoginRequestDto) => mapMe(await apiClient.login(body)),
    onSuccess: (user) => {
      queryClient.setQueryData(queryKeys.me, user);
      void queryClient.invalidateQueries();
    },
  });
}

export function useLogout() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: () => apiClient.logout(),
    onSuccess: () => {
      queryClient.setQueryData(queryKeys.me, null);
      queryClient.removeQueries({ predicate: (q) => q.queryKey[0] !== 'me' });
    },
  });
}

export function useDashboardOverview(enabled = true) {
  return useQuery({
    queryKey: queryKeys.dashboard,
    queryFn: async ({ signal }) =>
      mapDashboardOverview(await apiClient.getDashboardOverview(signal)),
    enabled,
  });
}

export function useSensors(enabled = true) {
  return useQuery({
    queryKey: queryKeys.sensors,
    queryFn: async ({ signal }) => {
      const page = await apiClient.getSensors(signal);
      return page.items.map(mapSensor);
    },
    enabled,
  });
}

export function useEvents(params: EventSearchParams = {}, enabled = true) {
  return useQuery({
    queryKey: queryKeys.events(params),
    queryFn: async ({ signal }) => {
      const page = await apiClient.getEvents(params, signal);
      return page.items.map(mapEvent);
    },
    enabled,
  });
}

export function useEventEnrichments(eventId: string | undefined, enabled = true) {
  return useQuery({
    queryKey: queryKeys.eventEnrichments(eventId ?? ''),
    queryFn: async ({ signal }) => {
      const page = await apiClient.getEventEnrichments(eventId!, signal);
      return page.items.map(mapEnrichment);
    },
    enabled: Boolean(eventId) && enabled,
  });
}

export function useEventPcap(eventId: string | undefined, enabled = true) {
  return useQuery({
    queryKey: queryKeys.eventPcap(eventId ?? ''),
    queryFn: async ({ signal }) => {
      const dto = await apiClient.getEventPcap(eventId!, signal);
      return dto ? mapPcapRef(dto) : null;
    },
    enabled: Boolean(eventId) && enabled,
  });
}

export function useInvestigations(status?: 'open' | 'closed', enabled = true) {
  return useQuery({
    queryKey: queryKeys.investigations(status),
    queryFn: async ({ signal }) => {
      const page = await apiClient.getInvestigations({ status }, signal);
      return page.items.map(mapInvestigationSummary);
    },
    enabled,
  });
}

export function useInvestigation(id: string | undefined, enabled = true) {
  return useQuery({
    queryKey: queryKeys.investigation(id ?? ''),
    queryFn: async ({ signal }) =>
      mapInvestigationSummary(await apiClient.getInvestigation(id!, signal)),
    enabled: Boolean(id) && enabled,
  });
}

export function useInvestigationEvidence(id: string | undefined, enabled = true) {
  return useQuery({
    queryKey: queryKeys.investigationEvidence(id ?? ''),
    queryFn: async ({ signal }) => {
      const page = await apiClient.getInvestigationEvidence(id!, signal);
      return page.items.map(mapEvent);
    },
    enabled: Boolean(id) && enabled,
  });
}

export function useInvestigationGraphDto(id: string | undefined, enabled = true) {
  return useQuery({
    queryKey: queryKeys.investigationGraph(id ?? ''),
    queryFn: ({ signal }) => apiClient.getInvestigationGraph(id!, signal),
    enabled: Boolean(id) && enabled,
  });
}

export function useInvestigationRisk(id: string | undefined, enabled = true) {
  return useQuery({
    queryKey: queryKeys.investigationRisk(id ?? ''),
    queryFn: async ({ signal }) => {
      const dto = await apiClient.getInvestigationRisk(id!, signal);
      return dto ? mapRiskAssessment(dto) : null;
    },
    enabled: Boolean(id) && enabled,
  });
}

export function useEnvironment(enabled = true) {
  return useQuery({
    queryKey: queryKeys.environment,
    queryFn: async ({ signal }) => {
      const state = await apiClient.getEnvironment(signal);
      return {
        assets: state.assets.map(mapAsset),
        firewallStates: state.firewall.map(mapFirewallState),
      };
    },
    enabled,
  });
}

export function useAssetRelationships(assetIds: string[], enabled = true) {
  const key = assetIds.slice().sort().join(',');
  return useQuery({
    queryKey: queryKeys.assetRelationships(key),
    queryFn: async ({ signal }) => {
      const pages = await Promise.all(
        assetIds.map((assetId) => apiClient.getAssetRelationships(assetId, signal)),
      );
      const seen = new Set<string>();
      const out = [];
      for (const page of pages) {
        for (const item of page.items) {
          if (!seen.has(item.id)) {
            seen.add(item.id);
            out.push(mapAssetRelationship(item));
          }
        }
      }
      return out;
    },
    enabled: assetIds.length > 0 && enabled,
  });
}

export function usePolicies(enabled = true) {
  return useQuery({
    queryKey: queryKeys.policies,
    queryFn: async ({ signal }) => {
      const page = await apiClient.getPolicies(signal);
      return page.items.map(mapPolicy);
    },
    enabled,
  });
}

export function useCreatePolicy() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async (body: PolicyCreateRequestDto) =>
      mapPolicy(await apiClient.createPolicy(body)),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: queryKeys.policies });
      void queryClient.invalidateQueries({ queryKey: queryKeys.audit });
    },
  });
}

export function useActions(enabled = true) {
  return useQuery({
    queryKey: queryKeys.actions,
    queryFn: async ({ signal }) => {
      const page = await apiClient.getActions({}, signal);
      return page.items.map(mapPolicyExecution);
    },
    enabled,
  });
}

export function useInvestigationReport(investigationId?: string, enabled = true) {
  return useQuery({
    queryKey: queryKeys.reports(investigationId),
    queryFn: async ({ signal }) =>
      mapInvestigationReport(await apiClient.getReports(investigationId, signal)),
    enabled,
  });
}

export function useAudit(enabled = true) {
  return useQuery({
    queryKey: queryKeys.audit,
    queryFn: async ({ signal }) => {
      try {
        const page = await apiClient.getAudit({}, signal);
        return { forbidden: false, items: page.items.map(mapAuditRecord) };
      } catch (error) {
        if (error instanceof ApiClientError && error.status === 403) {
          return { forbidden: true, items: [] };
        }
        throw error;
      }
    },
    enabled,
  });
}
