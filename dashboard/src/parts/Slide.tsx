import { Component, createRef, type ReactNode } from "react";
import { ease, speed } from "../theme";

interface Props {
  className?: string;
  children: ReactNode;
  /** Changes whenever the rows do. */
  order: string;
}

/**
 * A list whose rows slide to their new places, and whose new rows fade in. Give each row a data-row.
 * It's a class because only a class can measure the page right before React changes it.
 */
export class Slide extends Component<Props, object, Map<string, number> | null> {
  private list = createRef<HTMLUListElement>();

  private rows = () => [...this.list.current!.querySelectorAll<HTMLElement>("[data-row]")];

  getSnapshotBeforeUpdate(before: Props) {
    if (before.order === this.props.order) return null;
    return new Map(this.rows().map((row) => [row.dataset.row!, row.getBoundingClientRect().top]));
  }

  componentDidUpdate(_before: Props, _state: object, tops: Map<string, number> | null) {
    const time = speed("move");
    if (!tops || !time) return;
    let fresh = 0;
    const easing = ease();
    for (const row of this.rows()) {
      const before = tops.get(row.dataset.row!);
      const top = row.getBoundingClientRect().top;
      if (top > innerHeight + 200) break;
      if (before === undefined) {
        row.animate([{ opacity: 0, transform: "translateY(.5rem)" }, {}], {
          duration: speed("quick"),
          delay: Math.min(fresh++ * speed("stagger"), speed("fade")),
          easing,
          fill: "backwards",
        });
      } else if (Math.abs(before - top) > 1) {
        row.animate([{ transform: `translateY(${before - top}px)` }, {}], { duration: time, easing });
      }
    }
  }

  render() {
    return (
      <ul ref={this.list} className={this.props.className}>
        {this.props.children}
      </ul>
    );
  }
}
