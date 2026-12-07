"use client"

import { CanvasMock } from "./canvas"

// api open beside the canvas on Overview: the current release, replicas, usage and networking.
export function AppMock() {
  return <CanvasMock initialOpen="api" initialTab="overview" />
}
