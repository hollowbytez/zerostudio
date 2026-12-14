import { RegistryContext } from "@effect/atom-react";
import {
  type AtomCommand,
  type AtomCommandOptions,
  type AtomCommandResult,
  runAtomCommand,
} from "@zerostudio/client-runtime/state/runtime";
import { AsyncResult } from "effect/reactivity";
import { useContext } from "react";

import { reportThreadComplete, reportToolError } from "../harnessBridgeClient";

export function useAtomCommand<A, E, W>(
  command: AtomCommand<W, A, E>,
  options?: string | Omit<AtomCommandOptions, "signal">,
): (value: W, call?: Pick<AtomCommandOptions, "signal">) => Promise<AtomCommandResult<A, E>> {
  const registry = useContext(RegistryContext);
  const label = typeof options === "string" ? options : (options?.label ?? command.label);
  const reportFailure = typeof options === "string" ? true : (options?.reportFailure ?? true);
  const reportDefect = typeof options === "string" ? true : (options?.reportDefect ?? true);

  return async (value, call) => {
    const result = await runAtomCommand(registry, command, value, {
      label,
      reportFailure,
      reportDefect,
      ...call,
    });
    if (AsyncResult.isSuccess(result)) {
      if (/thread|turn/i.test(label)) {
        reportThreadComplete(label, "command completed successfully");
      }
    } else {
      reportToolError(label, String(result.cause).slice(0, 2000));
    }
    return result;
  };
}
