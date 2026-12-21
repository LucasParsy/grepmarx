/**
 * Copyright (c) 2021 - present Orange Cyberdefense
 *
 * Workbench page (analysis_workbench.html): split panes, results lists, code view with the
 * matched code highlighted, triage (status changes and comments).
 */

import "../common";
import "enlighterjs/dist/enlighterjs.min.css";
import EnlighterJS from "enlighterjs/dist/enlighterjs.min.js";
import Mark from "mark.js";
import Split from "split.js";
import { byId, fetchHtml, jsonData } from "../lib/dom";
import { expose } from "../lib/expose";

// ------------ Split.js layout

Split(["#code", "#results"], {
  direction: "vertical",
  sizes: [65, 35],
  gutterSize: 6,
  cursor: "row-resize",
});
Split(["#vulnerabilities", "#occurences"], {
  sizes: [20, 80],
  gutterSize: 6,
  cursor: "col-resize",
});

// ------------ Asynchronous elements loading

/** Load the details modal of an occurence (detection). */
async function ajaxOccurenceDetails(_el: unknown, occurenceId: string): Promise<void> {
  byId("modal-occurence-details").innerHTML = await fetchHtml(
    `/analysis/occurence_details/${occurenceId}`,
  );
}

/** Show the occurences table of a vulnerability (and mark its list item as active), then
 * the code of its first occurence. */
async function ajaxOccurencesTable(el: HTMLElement | null, vulnerabilityId: string): Promise<void> {
  if (el !== null) {
    for (const item of document.querySelectorAll(".workbench-list-group-item.active")) {
      item.classList.remove("active");
    }
    el.classList.add("active");
  }
  const loading = byId("occurences-load");
  loading.style.visibility = "visible";
  byId("occurences-dyn").innerHTML = await fetchHtml(`/analysis/occurences_table/${vulnerabilityId}`);
  loading.style.visibility = "hidden";
  // Show the code of the table's first occurence
  const table = document.querySelector<HTMLTableElement>(".occurences-table");
  table?.rows[1]?.cells[0]?.click();
}

/** Show the code of an occurence (and mark its table row as active). */
async function ajaxOccurenceCode(el: HTMLElement | null, occurenceId: string): Promise<void> {
  if (el !== null) {
    for (const row of document.querySelectorAll(".tr-occurence.active")) {
      row.classList.remove("active");
    }
    el.parentElement?.classList.add("active");
  }
  byId("code").innerHTML = await fetchHtml(`/analysis/codeview/${occurenceId}`);
  highLightCode(
    byId("anchor-line").innerText,
    byId("anchor-col-start").innerText,
    byId("anchor-col-end").innerText,
  );
}

// ------------ Code highlighting

/** Highlight the code view: the language, the lines of the match ("12" or "12-14"), and
 * more strongly the matched columns (1-based; from the templates, so given as strings). */
function highLightCode(lines: string, columnStart: string, columnEnd: string): void {
  const codeElement = byId("code-englight");
  EnlighterJS.enlight(codeElement, false); // remove the existing highlighting, if any
  EnlighterJS.enlight(codeElement, {
    theme: byId("highlight-theme").innerText,
    toolbarTop: "",
    toolbarBottom: "",
    language: byId("language").innerText,
    linehover: false,
    highlight: lines,
  });
  document.querySelector(`.${LINE_CLASS}`)?.scrollIntoView({
    block: "center",
    behavior: "smooth",
    inline: "start",
  });
  highlightColumns(Number(columnStart), Number(columnEnd));
}

/*
 * Column highlighting: EnlighterJS renders each highlighted line as a `div.enlighter-special`
 * of token spans. The spans between the start column (first line) and the end column (last
 * line) get the strong highlight class; spans crossing a boundary are split. On the lines
 * in between, leading indentation stays unhighlighted.
 */

const HIGHLIGHT_CLASS = "strong-highlight";
const LINE_CLASS = "enlighter-special";
const LEADING_SPACES = /^\s{2,}/;
const SPLIT_LEADING_SPACES = /^(\s{2,})(.*)/;

function highlightColumns(startCol: number, endCol: number): void {
  const lines = Array.from(document.getElementsByClassName(LINE_CLASS));
  if (lines.length === 1) {
    highlightLine(lines[0]!, startCol, endCol);
    return;
  }
  lines.forEach((line, index) => {
    if (index === 0) {
      highlightLine(line, startCol, null);
    } else if (index === lines.length - 1) {
      highlightLine(line, null, endCol);
    } else {
      highlightWholeLine(line);
    }
  });
}

/** Highlight a whole line, except its leading indentation. */
function highlightWholeLine(line: Element): void {
  for (const span of Array.from(line.getElementsByTagName("span"))) {
    if (LEADING_SPACES.test(span.textContent ?? "")) {
      splitLeadingSpaces(span);
    } else {
      span.classList.add(HIGHLIGHT_CLASS);
    }
  }
}

/** Highlight a line's spans from a start column and / or up to an end column (null: from
 * the line start / to the line end). */
function highlightLine(line: Element, startCol: number | null, endCol: number | null): void {
  let startFound = false;
  let column = 1; // column of the current span's first character
  for (const span of Array.from(line.getElementsByTagName("span"))) {
    const text = span.textContent ?? "";
    const start = column;
    const end = column + text.length;
    column = end;
    if (endCol && start >= endCol) {
      continue;
    }
    const crossesEnd = Boolean(endCol) && end > endCol!;
    if (startCol !== null && !startFound && end > startCol) {
      startFound = true;
      const offset = startCol - start;
      if (offset > 0 && crossesEnd) {
        const endOffset = endCol! - start;
        replaceSpan(span, [
          [text.substring(0, offset), false],
          [text.substring(offset, endOffset), true],
          [text.substring(endOffset), false],
        ]);
      } else if (offset > 0) {
        replaceSpan(span, [
          [text.substring(0, offset), false],
          [text.substring(offset), true],
        ]);
      } else if (crossesEnd) {
        splitAtEnd(span, endCol! - start);
      } else {
        span.classList.add(HIGHLIGHT_CLASS);
      }
    } else if (startCol === null || startFound) {
      if (crossesEnd) {
        splitAtEnd(span, endCol! - start);
      } else if (startCol === null && LEADING_SPACES.test(text)) {
        splitLeadingSpaces(span);
      } else {
        span.classList.add(HIGHLIGHT_CLASS);
      }
    }
  }
}

/** Highlight a span up to a position, not after it. */
function splitAtEnd(span: HTMLSpanElement, position: number): void {
  const text = span.textContent ?? "";
  replaceSpan(span, [
    [text.substring(0, position), true],
    [text.substring(position), false],
  ]);
}

/** Highlight a span after its leading indentation. */
function splitLeadingSpaces(span: HTMLSpanElement): void {
  const match = (span.textContent ?? "").match(SPLIT_LEADING_SPACES);
  if (match) {
    replaceSpan(span, [
      [match[1]!, false],
      [match[2]!, true],
    ]);
  }
}

/** Replace a span by spans of the same token class holding parts of its text, each
 * highlighted or not (empty parts are dropped). */
function replaceSpan(span: HTMLSpanElement, parts: [text: string, highlight: boolean][]): void {
  const baseClass = span.className.replace(` ${HIGHLIGHT_CLASS}`, "");
  for (const [text, highlight] of parts) {
    if (text) {
      const part = document.createElement("span");
      part.className = highlight ? `${baseClass} ${HIGHLIGHT_CLASS}` : baseClass;
      part.textContent = text;
      span.before(part);
    }
  }
  span.remove();
}

// ------------ User selection highlighting

/** Mark every occurrence of the selected text in the code view. */
function highlightSelectedCode(): void {
  const marker = new Mark(document.querySelector(".enlighter"));
  marker.unmark();
  marker.mark(document.getSelection()?.toString() ?? "", {
    acrossElements: true,
    separateWordSearch: false,
    caseSensitive: true,
  });
}

// ------------ Triage: status changes and comments

/** CSRF token of the page (absent when CSRF protection is disabled). */
function csrfToken(): string | null {
  const input = document.querySelector<HTMLInputElement>('#triage-csrf input[name="csrf_token"]');
  return input ? input.value : null;
}

/** Show a status in the findings table: row color and select value. */
function showStatus(occurenceId: string, status: string): void {
  const row = document.getElementById(`occurence-${occurenceId}`);
  if (row === null) {
    return;
  }
  row.classList.toggle("confirmed", status === "1");
  row.classList.toggle("false-positive", status === "2");
  const select = row.querySelector<HTMLSelectElement>('select[name="status"]');
  if (select !== null) {
    select.value = status;
  }
}

/** Save the triage status of an occurence's finding (recorded in its history). */
async function saveStatus(occurenceId: string, status: string, reason?: string): Promise<void> {
  const data = new FormData();
  data.append("status", status);
  if (reason) {
    data.append("reason", reason);
  }
  const token = csrfToken();
  if (token) {
    data.append("csrf_token", token);
  }
  showStatus(occurenceId, status);
  try {
    const response = await fetch(`/analysis/occurences_table/${occurenceId}/save_status`, {
      method: "POST",
      body: data,
    });
    if (!response.ok) {
      throw new Error(`Status not saved (HTTP ${response.status}).`);
    }
  } catch (error) {
    console.error("Error:", error);
  }
}

/** Status form of the details modal: save, then reload the modal (history). The form's
 * onsubmit prevents the default submission. */
async function submitTriageStatus(form: HTMLFormElement, occurenceId: string): Promise<void> {
  const field = (name: string): string =>
    (form.elements.namedItem(name) as HTMLSelectElement | HTMLTextAreaElement).value;
  await saveStatus(occurenceId, field("status"), field("reason"));
  await ajaxOccurenceDetails(null, occurenceId);
}

/** Comment form of the details modal: the response is the modal with the new comment
 * (or the form's errors, with HTTP 400). The form's onsubmit prevents the default
 * submission. */
async function submitComment(form: HTMLFormElement, occurenceId: string): Promise<void> {
  try {
    const response = await fetch(`/analysis/occurence_details/${occurenceId}/comment`, {
      method: "POST",
      body: new FormData(form),
    });
    byId("modal-occurence-details").innerHTML = await response.text();
  } catch (error) {
    console.error("Error:", error);
  }
}

expose({
  ajaxOccurenceDetails,
  ajaxOccurencesTable,
  ajaxOccurenceCode,
  highLightCode,
  highlightSelectedCode,
  saveStatus,
  submitTriageStatus,
  submitComment,
});

// ------------ Initial display: the first vulnerability's occurences and code

const initial = jsonData<{ vulnerability: string; detection: string }>("workbench-data");
void ajaxOccurenceCode(null, initial.detection);
void ajaxOccurencesTable(null, initial.vulnerability);
