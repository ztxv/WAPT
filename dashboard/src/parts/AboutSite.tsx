import type { ReactNode } from "react";
import { count } from "../text";
import type { Known, SiteInfo } from "../types";

const dayFormat = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeZone: "UTC" });
const day = (date: string) => dayFormat.format(new Date(date));

/** What WAPT knows about the site besides its problems. The two lines people look for first are always open. */
export function AboutSite({ info }: { info: SiteInfo }) {
  const { hosted_by, built_with, dns, outside } = info;
  const domain = outside?.domain;
  if (!hosted_by && !built_with.length && !dns.length && !outside) return null;
  return (
    <section className="about-site" aria-labelledby="about-site">
      <h2 id="about-site">About this site</h2>
      <dl className="checks">
        {hosted_by && <Row title="Hosted by" known={[hosted_by]} />}
        {built_with.length > 0 && <Row title="Built with" known={built_with} />}
        {domain && (
          <Row title="Domain">
            {domain.name}
            {domain.registrar && `, registered at ${domain.registrar}`}
            <p>
              {domain.registered && `Registered ${day(domain.registered)}. `}
              {domain.expires && `Expires ${day(domain.expires)}. `}
              According to rdap.org.
            </p>
          </Row>
        )}
        {!!outside?.seen_ports.length && (
          <Row title="Seen by Shodan">
            {outside.seen_ports.length === 1 ? "Port" : "Ports"} {outside.seen_ports.join(", ")}
            <p>Open at some point. WAPT hasn't confirmed this.</p>
          </Row>
        )}
      </dl>
      {dns.length > 0 && (
        <details>
          <summary>{count(dns.length, "DNS record")}</summary>
          <ul className="records">
            {dns.map(({ type, value }) => (
              <li key={`${type} ${value}`}>
                <span>{type}</span>
                <code>{value}</code>
              </li>
            ))}
          </ul>
        </details>
      )}
      {!!outside?.subdomains.length && (
        <details>
          <summary>{count(outside.subdomains.length, "subdomain")}</summary>
          <p>Names that ever got an HTTPS certificate, according to crt.sh. Some may be long gone.</p>
          <ul>
            {outside.subdomains.map((name) => (
              <li key={name}>
                <code>{name}</code>
              </li>
            ))}
          </ul>
        </details>
      )}
      {outside?.notes.map((note) => (
        <p key={note} className="off">
          {note}
        </p>
      ))}
    </section>
  );
}

function Row({ title, known, children }: { title: string; known?: Known[]; children?: ReactNode }) {
  return (
    <div>
      <dt>{title}</dt>
      <dd>
        {known?.map(({ name, sure, why }) => (
          <div key={name}>
            {sure ? name : `Probably ${name}`}
            <p>{why}</p>
          </div>
        ))}
        {children}
      </dd>
    </div>
  );
}
