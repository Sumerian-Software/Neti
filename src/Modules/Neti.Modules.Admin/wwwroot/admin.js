// WebSockets only: no negotiate round trip and no long-polling fallback, so a circuit never needs sticky sessions.
Blazor.start({
  circuit: {
    configureSignalR: builder => builder.withUrl("_blazor", { skipNegotiation: true, transport: 1 })
  }
});
