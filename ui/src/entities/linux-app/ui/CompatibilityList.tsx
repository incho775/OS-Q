import { compatibilityCatalog } from "../model/catalog";

export function CompatibilityList() {
  return (
    <ul className="compatibility-list">
      {compatibilityCatalog.map((entry) => (
        <li className="compatibility-item" key={entry.id}>
          <div>
            <div className="compatibility-item__name">{entry.name}</div>
            <p className="compatibility-item__detail">{entry.detail}</p>
          </div>
          <span
            className={`compatibility-item__arch${
              entry.support === "conditional" ? " compatibility-item__arch--conditional" : ""
            }`}
          >
            {entry.architecture}
          </span>
        </li>
      ))}
    </ul>
  );
}

