import { redirect } from "next/navigation"
import { HOME_ROUTE } from "@/components/shell/nav-items"

export default function Home() {
  redirect(HOME_ROUTE)
}
