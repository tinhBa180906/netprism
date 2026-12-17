import { useCallback, useEffect, useRef, useState } from "react";
import type {
  CaptureStatus,
  FlowPrediction,
  WsConnectionState,
  WsMessage,
} from "../types/netprism";
import {
  calculateBackoffDelayMs,
  DEFAULT_MAX_FLOW_BUFFER,
  mergeLiveFlowBuffer,
  resolveWebSocketUrl,
} from "../utils/streamBuffer";

const HEARTBEAT_INTERVAL_MS = 25_000;

export interface UseFlowStreamOptions {
  wsUrlOverride?: string;
  onFlowReceived?: (flow: FlowPrediction) => void;
}

export interface FlowStreamState {
  connectionState: WsConnectionState;
  reconnectAttempt: number;
  liveFlows: FlowPrediction[];
  captureStatus: CaptureStatus | null;
  lastMessageAt: string | null;
  clearLiveBuffer: () => void;
  hydrateInitialFlows: (flows: FlowPrediction[]) => void;
}

export function useFlowStream(options: UseFlowStreamOptions = {}): FlowStreamState {
  const { wsUrlOverride, onFlowReceived } = options;

  const [connectionState, setConnectionState] = useState<WsConnectionState>("connecting");
  const [reconnectAttempt, setReconnectAttempt] = useState<number>(0);
  const [liveFlows, setLiveFlows] = useState<FlowPrediction[]>([]);
  const [captureStatus, setCaptureStatus] = useState<CaptureStatus | null>(null);
  const [lastMessageAt, setLastMessageAt] = useState<string | null>(null);

  const attemptRef = useRef<number>(0);
  const onFlowRef = useRef<((flow: FlowPrediction) => void) | undefined>(onFlowReceived);

  useEffect(() => {
    onFlowRef.current = onFlowReceived;
  }, [onFlowReceived]);

  const clearLiveBuffer = useCallback(() => {
    setLiveFlows([]);
  }, []);

  const hydrateInitialFlows = useCallback((flows: FlowPrediction[]) => {
    setLiveFlows((prev) => {
      if (prev.length > 0) {
        return prev;
      }
      return flows.slice(0, DEFAULT_MAX_FLOW_BUFFER);
    });
  }, []);

  useEffect(() => {
    let isDisposed = false;
    let socket: WebSocket | null = null;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
    let heartbeatTimer: ReturnType<typeof setInterval> | null = null;

    const clearTimers = () => {
      if (reconnectTimer !== null) {
        clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      if (heartbeatTimer !== null) {
        clearInterval(heartbeatTimer);
        heartbeatTimer = null;
      }
    };

    const connect = () => {
      if (isDisposed) {
        return;
      }

      const url = resolveWebSocketUrl(
        wsUrlOverride ?? import.meta.env?.VITE_WS_URL,
      );
      setConnectionState(attemptRef.current > 0 ? "reconnecting" : "connecting");

      socket = new WebSocket(url);

      socket.onopen = () => {
        if (isDisposed) {
          socket?.close();
          return;
        }
        attemptRef.current = 0;
        setReconnectAttempt(0);
        setConnectionState("connected");

        heartbeatTimer = setInterval(() => {
          if (socket && socket.readyState === WebSocket.OPEN) {
            socket.send("ping");
          }
        }, HEARTBEAT_INTERVAL_MS);
      };

      socket.onmessage = (event: MessageEvent<string>) => {
        if (isDisposed) {
          return;
        }
        setLastMessageAt(new Date().toISOString());
        try {
          const parsed = JSON.parse(event.data) as WsMessage;
          if (parsed.type === "status") {
            setCaptureStatus(parsed.data);
          } else if (parsed.type === "flow_prediction") {
            setLiveFlows((prev) =>
              mergeLiveFlowBuffer(prev, parsed.data, DEFAULT_MAX_FLOW_BUFFER),
            );
            onFlowRef.current?.(parsed.data);
          }
        } catch {
          // Ignore non-JSON frames safely
        }
      };

      socket.onclose = () => {
        clearTimers();
        if (isDisposed) {
          setConnectionState("disconnected");
          return;
        }
        const delayMs = calculateBackoffDelayMs(attemptRef.current);
        attemptRef.current += 1;
        setReconnectAttempt(attemptRef.current);
        setConnectionState("reconnecting");
        reconnectTimer = setTimeout(connect, delayMs);
      };

      socket.onerror = () => {
        socket?.close();
      };
    };

    connect();

    return () => {
      isDisposed = true;
      clearTimers();
      if (socket) {
        socket.onclose = null;
        socket.close();
      }
    };
  }, [wsUrlOverride]);

  return {
    connectionState,
    reconnectAttempt,
    liveFlows,
    captureStatus,
    lastMessageAt,
    clearLiveBuffer,
    hydrateInitialFlows,
  };
}
