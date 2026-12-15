import type { ColorValue } from "react-native";
import Svg, { Path } from "react-native-svg";
import { withUniwind } from "uniwind";

const ThemedPath = withUniwind(Path);

export function ZeroStudioWordmark(props: {
  readonly height: number;
  readonly color?: ColorValue;
  readonly colorClassName?: string;
}) {
  return (
    <Svg
      accessibilityLabel="ZeroStudio"
      height={props.height}
      width={props.height}
      viewBox="0 0 256 256"
    >
      <ThemedPath
        d="M40 48 H216 V84 L96 172 H216 V208 H40 V172 L160 84 H40 Z"
        color={props.color}
        colorClassName={props.colorClassName}
        fill="currentColor"
      />
    </Svg>
  );
}
