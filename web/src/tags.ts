/** The tags in what a person typed, who may leave out the `tag:`. */
export function parseTags(text: string): string[] {
  return text
    .split(/[\s,]+/)
    .filter(Boolean)
    .map((tag) => (tag.startsWith("tag:") ? tag : `tag:${tag}`));
}
