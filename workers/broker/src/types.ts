import type { BrokerCoordinatorDO } from "./coordinator.js";

export interface BrokerEnv {
  ASSETS: Fetcher;
  DB: D1Database;
  BROKER_COORDINATOR: DurableObjectNamespace<BrokerCoordinatorDO>;
  ORCHESTRATOR_SVC?: Fetcher;
  RESEARCHER_SVC?: Fetcher;
  EXECUTOR_SVC?: Fetcher;
  CHECKPOINT_SVC?: Fetcher;
  BROKER_ORIGIN: string;
  ORCHESTRATOR_ORIGIN: string;
  RESEARCHER_ORIGIN: string;
  EXECUTOR_ORIGIN: string;
  CHECKPOINT_ORIGIN: string;
  BROKER_PRIVATE_KEY_JSON?: string;
  ALLOW_DEV_EPHEMERAL_KEY?: string;
}
