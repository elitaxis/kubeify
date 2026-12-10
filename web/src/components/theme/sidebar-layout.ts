import { createLocalStorage, createPreference } from "@ui-sdk/core"

export const SIDEBAR_STORAGE_KEY = "kubeify-sidebar"

// The sidebar is labeled (expanded) or an icon rail (collapsed), per browser. Applied to <html> as data-sidebar
// by the boot script in <head>, so the saved width is there from first paint (no jump on load); the shell's CSS
// styles by the attribute, React reads it only for labels and tooltips.
export const sidebarLayout = createPreference({
  values: ["expanded", "collapsed"],
  defaultValue: "expanded",
  attribute: "data-sidebar",
  global: true,
  storage: createLocalStorage(SIDEBAR_STORAGE_KEY),
})
