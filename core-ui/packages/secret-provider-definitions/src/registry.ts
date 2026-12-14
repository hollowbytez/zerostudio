import { makeSecretProviderDefinitionRegistry } from "@zerostudio/secret-provider-core/shared/definition";
import * as OnePassword from "@zerostudio/secret-provider-onepassword/shared/definition";

export const builtInSecretProviderDefinitions = makeSecretProviderDefinitionRegistry([
  OnePassword.definition,
]);
