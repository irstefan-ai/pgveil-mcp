export declare const PGVEIL_MCP_SERVER_INFO: { readonly name: "pgveil-mcp"; readonly version: string };
export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}
export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string };
}
export declare function handleMcpJsonRpcMessage(msg: JsonRpcRequest): JsonRpcResponse | null;
export declare class McpStdioTransport {
  constructor(writeRaw: (chunk: string) => void);
  feed(chunk: Buffer | string): void;
}
export declare function startMcpStdioServer(): McpStdioTransport;
