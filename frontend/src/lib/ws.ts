import type { QueryClient } from '@tanstack/react-query';
import type { NotificationDto } from '../api/dto';
import { apiClient } from '../api/client';
import { queryKeys } from '../api/queries';

export const WS_TRY_AGAIN_LATER_CODE = 1013;

export interface WebSocketLike {
  readonly readyState: number;
  onopen: ((ev: Event) => void) | null;
  onmessage: ((ev: MessageEvent<string>) => void) | null;
  onerror: ((ev: Event) => void) | null;
  onclose: ((ev: CloseEvent) => void) | null;
  close(code?: number, reason?: string): void;
}

export type WebSocketFactory = (url: string) => WebSocketLike;

export interface NotificationSocketOptions {
  baseOrigin?: string;
  initialSeq?: number;
  createSocket?: WebSocketFactory;
  catchUpRest?: (afterSeq: number) => Promise<NotificationDto[]>;
  onNotification: (notification: NotificationDto) => void;
  onStateChange?: (state: 'connecting' | 'open' | 'reconnecting' | 'closed') => void;
  baseDelayMs?: number;
  maxDelayMs?: number;
}

export function buildWsUrl(baseOrigin: string | undefined, afterSeq: number): string {
  const origin =
    baseOrigin ??
    (typeof window !== 'undefined'
      ? window.location.origin.replace(/^http:/i, 'ws:').replace(/^https:/i, 'wss:')
      : 'ws://localhost');
  const trimmed = origin.replace(/\/+$/, '');
  const query = afterSeq > 0 ? `?after_seq=${afterSeq}` : '';
  return `${trimmed}/api/v1/ws${query}`;
}

/**
 * Invalidation-only handler per `frontend-guide.md`:
 * WebSocket messages never patch state directly; they invalidate the matching
 * TanStack Query caches so REST remains the single source of truth.
 */
export function invalidateQueriesForNotification(
  queryClient: QueryClient,
  notification: NotificationDto,
): void {
  const invId =
    typeof notification.ref.investigation_id === 'string'
      ? notification.ref.investigation_id
      : undefined;
  const sensorId =
    typeof notification.ref.sensor_id === 'string' ? notification.ref.sensor_id : undefined;

  switch (notification.type) {
    case 'event.ingested':
      void queryClient.invalidateQueries({ queryKey: ['events'] });
      void queryClient.invalidateQueries({ queryKey: queryKeys.dashboard });
      break;
    case 'investigation.created':
      void queryClient.invalidateQueries({ queryKey: ['investigations'] });
      void queryClient.invalidateQueries({ queryKey: queryKeys.dashboard });
      break;
    case 'investigation.updated':
    case 'evidence.linked':
    case 'risk.updated':
      void queryClient.invalidateQueries({ queryKey: ['investigations'] });
      void queryClient.invalidateQueries({ queryKey: ['reports'] });
      void queryClient.invalidateQueries({ queryKey: queryKeys.dashboard });
      if (invId) {
        void queryClient.invalidateQueries({ queryKey: queryKeys.investigation(invId) });
      }
      break;
    case 'sensor.health_changed':
      void queryClient.invalidateQueries({ queryKey: queryKeys.sensors });
      void queryClient.invalidateQueries({ queryKey: ['reports'] });
      void queryClient.invalidateQueries({ queryKey: queryKeys.dashboard });
      if (sensorId) {
        void queryClient.invalidateQueries({ queryKey: queryKeys.sensorHealth(sensorId) });
      }
      break;
    case 'policy.triggered':
    case 'action.completed':
    case 'action.failed':
      void queryClient.invalidateQueries({ queryKey: queryKeys.actions });
      void queryClient.invalidateQueries({ queryKey: queryKeys.audit });
      void queryClient.invalidateQueries({ queryKey: queryKeys.environment });
      void queryClient.invalidateQueries({ queryKey: ['reports'] });
      void queryClient.invalidateQueries({ queryKey: queryKeys.dashboard });
      void queryClient.invalidateQueries({ queryKey: ['investigations'] });
      break;
    default:
      void queryClient.invalidateQueries({ queryKey: queryKeys.dashboard });
      break;
  }
}

/**
 * WebSocket notification client with `seq`-based resume.
 *
 * Keeps the highest `seq` received and reconnects with `?after_seq=<seq>`.
 * Handles close code `1013` (server lag) and transient drops with bounded
 * exponential backoff plus optional REST catch-up via `/api/v1/notifications`.
 */
export class PhantomNotificationSocket {
  private lastSeq: number;
  private socket: WebSocketLike | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private stopped = false;
  private attempt = 0;
  private readonly options: NotificationSocketOptions;

  constructor(options: NotificationSocketOptions) {
    this.options = options;
    this.lastSeq = Math.max(0, options.initialSeq ?? 0);
  }

  get highestSeq(): number {
    return this.lastSeq;
  }

  connect(): void {
    if (this.stopped) return;
    this.clearReconnectTimer();
    this.options.onStateChange?.(this.attempt > 0 ? 'reconnecting' : 'connecting');

    const factory: WebSocketFactory =
      this.options.createSocket ?? ((url) => new WebSocket(url) as unknown as WebSocketLike);
    const url = buildWsUrl(this.options.baseOrigin, this.lastSeq);
    const ws = factory(url);
    this.socket = ws;

    ws.onopen = () => {
      if (this.stopped) {
        ws.close(1000, 'closed');
        return;
      }
      this.attempt = 0;
      this.options.onStateChange?.('open');
    };

    ws.onmessage = (event) => {
      if (this.stopped) return;
      try {
        const parsed = JSON.parse(event.data) as NotificationDto;
        this.acceptNotification(parsed);
      } catch {
        // Ignore malformed non-JSON frame.
      }
    };

    ws.onerror = () => {
      // Close event handles reconnect scheduling.
    };

    ws.onclose = (event) => {
      if (this.socket === ws) {
        this.socket = null;
      }
      if (this.stopped) {
        this.options.onStateChange?.('closed');
        return;
      }

      if (event.code === WS_TRY_AGAIN_LATER_CODE) {
        void this.catchUpBeforeReconnect();
      }
      this.scheduleReconnect();
    };
  }

  private acceptNotification(notification: NotificationDto): void {
    if (typeof notification?.seq !== 'number' || typeof notification?.type !== 'string') {
      return;
    }
    if (notification.seq <= this.lastSeq) {
      return;
    }
    this.lastSeq = notification.seq;
    this.options.onNotification(notification);
  }

  private async catchUpBeforeReconnect(): Promise<void> {
    const fetchMissed =
      this.options.catchUpRest ??
      (async (afterSeq: number) => {
        const page = await apiClient.getNotifications(afterSeq);
        return page.items;
      });
    try {
      const missed = await fetchMissed(this.lastSeq);
      for (const item of missed) {
        this.acceptNotification(item);
      }
    } catch {
      // Reconnect will still pass `after_seq`.
    }
  }

  private scheduleReconnect(): void {
    if (this.stopped) return;
    this.clearReconnectTimer();
    const baseDelay = this.options.baseDelayMs ?? 500;
    const maxDelay = this.options.maxDelayMs ?? 15_000;
    const delay = Math.min(maxDelay, baseDelay * 2 ** this.attempt);
    this.attempt += 1;
    this.options.onStateChange?.('reconnecting');
    this.reconnectTimer = setTimeout(() => {
      this.connect();
    }, delay);
  }

  private clearReconnectTimer(): void {
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
  }

  close(): void {
    this.stopped = true;
    this.clearReconnectTimer();
    if (this.socket) {
      const current = this.socket;
      this.socket = null;
      current.close(1000, 'client unmount');
    }
    this.options.onStateChange?.('closed');
  }
}
