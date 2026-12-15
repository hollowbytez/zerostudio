import { OPTIONAL_NAVIGATION_ENTRIES } from "@zerostudio/client-runtime/navigation-entries";
import * as Schema from "effect/Schema";
import { useLocalStorage } from "./useLocalStorage";

const HiddenNavigationEntries = Schema.Array(Schema.Literals(OPTIONAL_NAVIGATION_ENTRIES));
const DEFAULT_HIDDEN_ENTRIES: typeof HiddenNavigationEntries.Type = [];

export function useHiddenNavigationEntries() {
  return useLocalStorage(
    "zerostudio.hiddenNavigationEntries",
    DEFAULT_HIDDEN_ENTRIES,
    HiddenNavigationEntries,
  );
}
