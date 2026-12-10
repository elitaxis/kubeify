import { Box, Database, type LucideIcon } from "lucide-react"
import canvas from "@/features/canvas/canvas.module.css"
import styles from "./auth.module.css"

// A decorative picture of a project canvas for the signed-out pages: four tiles in the canvas's own style
// and layout (columns by dependency, a database under the app that uses it, edges for references). Only
// generic names and kinds, no images, states or addresses, so nothing reads as this instance's projects.
const WIDTH = 240
const HEIGHT = 58
const COLUMN = WIDTH + 80
const ROW = HEIGHT + 56
const MID = HEIGHT / 2

const tiles: { name: string; kind: string; icon: LucideIcon; x: number; y: number }[] = [
  { name: "web", kind: "App", icon: Box, x: 0, y: 0 },
  { name: "api", kind: "App", icon: Box, x: COLUMN, y: 0 },
  { name: "worker", kind: "App", icon: Box, x: 0, y: ROW },
  { name: "postgres", kind: "Database", icon: Database, x: COLUMN, y: ROW },
]

// web → api and worker → postgres across, api → postgres down its column, as the canvas draws them.
const edges: [number, number, number, number][] = [
  [WIDTH, MID, COLUMN, MID],
  [WIDTH, ROW + MID, COLUMN, ROW + MID],
  [COLUMN + WIDTH / 2, HEIGHT, COLUMN + WIDTH / 2, ROW],
]

export function AuthSchematic() {
  return (
    <div className={styles.schematic} style={{ width: COLUMN + WIDTH, height: ROW + HEIGHT }}>
      <svg className={styles.schematicEdges} width={COLUMN + WIDTH} height={ROW + HEIGHT} focusable="false">
        {edges.map(([x1, y1, x2, y2]) => (
          <g key={`${x1},${y1}`}>
            <path d={`M${x1},${y1} L${x2},${y2}`} />
            <circle cx={x1} cy={y1} r={2.5} />
            <circle cx={x2} cy={y2} r={2.5} />
          </g>
        ))}
      </svg>
      {tiles.map(({ name, kind, icon: Icon, x, y }) => (
        <div key={name} className={`${canvas.tile} ${styles.schematicTile}`} style={{ left: x, top: y, width: WIDTH, height: HEIGHT }}>
          <span className={canvas.tileHead}>
            <span className={canvas.tileIcon}>
              <Icon />
            </span>
            <span className={canvas.tileName}>
              <span translate="no">{name}</span>
            </span>
            <span className={`${canvas.tileMeta} ${styles.schematicKind}`}>{kind}</span>
          </span>
        </div>
      ))}
    </div>
  )
}
