import type { Kind, KindId } from "../types";
import { count } from "../text";
import { Choice } from "./Choice";

interface Props {
  title: string;
  kinds: Kind[];
  value: KindId;
  onChange: (kind: KindId) => void;
}

/** Light, standard or deep, with what the picked one does. */
export function KindChoice({ title, kinds, value, onChange }: Props) {
  const kind = kinds.find(({ id }) => id === value)!;
  return (
    <div>
      <Choice title={title} options={kinds.map(({ id, name }) => ({ value: id, text: name }))} value={value} onChange={onChange} />
      {/* The key makes this a new element each time, so the text fades in. */}
      <p key={value} className="about" aria-live="polite">
        <b>{kind.headline}</b> {kind.text} Up to {count(kind.max_pages, "page")} and {count(kind.max_requests, "request")}
        {kind.lowered ? ", which is the limit in your scope file." : "."}
      </p>
    </div>
  );
}
