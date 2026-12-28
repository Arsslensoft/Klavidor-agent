export {
  IPC_PROTOCOL,
  PLACEHOLDER_KEY,
  KlavidorBrokerError,
  type ErrorCode,
  type IpcErrorPayload,
} from "./ipc1.ts";

export {
  KlavidorAgentClient,
  HttpHandle,
  BrowserHandle,
  resolveSocketPath,
  type ConnectOptions,
  type HelloResult,
  type GrantDescriptor,
  type HttpOpenOptions,
  type HttpOnceOptions,
  type ProfileRunOptions,
  type ProfileRunOutput,
  type BrowserActionResult,
} from "./client.ts";

export {
  createKlavidorTools,
  toAnthropicTools,
  toOpenAITools,
  toVercelAITools,
  toLangGraphTools,
  type KlavidorTool,
} from "./adapters.ts";
