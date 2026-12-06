"use client"

import { CanvasMock } from "./canvas"

// api open beside the canvas on Deployments: deploy #1483 at Build with its log.
export function DeployLogMock() {
  return <CanvasMock initialOpen="api" initialTab="deployments" deploying />
}
