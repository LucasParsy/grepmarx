/**
 * ApplicationInspector results (analysis/app_inspector.html): feature icons (greyed out
 * when no match has their tags); clicking one lists its matches, clicking a match shows
 * its files.
 */

import "../common";
import { byId, fetchHtml, jsonData } from "../lib/dom";
import { expose } from "../lib/expose";

/** AppInspector matches: id and tags (a feature icon's `data-target` is a regex on them). */
const matches = jsonData<{ id: number; tags: string }[]>("app-inspector-matches");

/** Show a tag's source excerpt (in the files modal). */
async function ajaxInspExcerpt(id: string): Promise<void> {
  const excerpt = byId("excerpt_base");
  excerpt.innerHTML = await fetchHtml(`/analysis/inspector/excerpt/${id}`);
  excerpt.style.visibility = "visible";
}

/** Show the files of a match (in the files modal). */
async function ajaxInspDetails(matchId: number): Promise<void> {
  const modal = byId("file_listing_modal");
  modal.innerHTML = await fetchHtml(`/analysis/inspector/occurence/${matchId}`);
  modal.style.visibility = "visible";
}

/** A feature icon's regex on the tags (its `data-target`), case-insensitive. */
function featureRegex(icon: HTMLElement): RegExp | null {
  const target = icon.dataset.target;
  if (!target) {
    console.error("Feature icon without a target regular expression");
    return null;
  }
  return new RegExp(target, "i");
}

/** List the matches of a feature in the "Associated Rules" table. */
function showFeatureMatches(icon: HTMLElement): void {
  const regex = featureRegex(icon);
  if (regex === null) {
    return;
  }
  const tbody = byId("features").querySelector("table tbody");
  tbody?.replaceChildren(
    ...matches
      .filter((match) => regex.test(match.tags))
      .map((match) => {
        const link = document.createElement("a");
        link.href = "#";
        link.dataset.toggle = "modal";
        link.dataset.target = "#file_listing_modal";
        link.textContent = match.tags;
        link.addEventListener("click", () => void ajaxInspDetails(match.id));
        const cell = document.createElement("td");
        cell.append(link);
        const row = document.createElement("tr");
        row.append(cell);
        return row;
      }),
  );
}

for (const icon of document.querySelectorAll<HTMLElement>("a.feature_icon")) {
  const regex = featureRegex(icon);
  if (regex !== null && !matches.some((match) => regex.test(match.tags))) {
    icon.style.color = "grey";
  }
  icon.addEventListener("click", () => showFeatureMatches(icon));
}

expose({ ajaxInspExcerpt });
