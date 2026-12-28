import { createFileRoute } from "@tanstack/react-router"
import { SignInMock } from "@/gallery/screens/auth"

export const Route = createFileRoute("/_gallery/screens/sign-in")({
  staticData: { title: "Sign in (mock)" },
  component: SignInMock,
})
