import { useId } from "react";

interface Props<Value extends string> {
  title: string;
  options: readonly { value: Value; text: string }[];
  value: Value;
  onChange: (value: Value, input: HTMLInputElement) => void;
}

/** Pick one of three. These are real radio buttons, so the arrow keys work. */
export function Choice<Value extends string>({ title, options, value, onChange }: Props<Value>) {
  const name = useId();
  const place = options.findIndex((option) => option.value === value);
  return (
    <fieldset>
      <legend>{title}</legend>
      <div className="choice" style={{ "--at": place } as React.CSSProperties}>
        {options.map((option) => (
          <label key={option.value}>
            <input
              type="radio"
              name={name}
              value={option.value}
              checked={option.value === value}
              onChange={(event) => onChange(option.value, event.currentTarget)}
            />
            {option.text}
          </label>
        ))}
      </div>
    </fieldset>
  );
}
