/** Centred section title of the marketing pages: eyebrow, heading, optional intro. */
export function SectionHeading({
  id,
  eyebrow,
  title,
  intro,
  level = 2,
}: {
  id: string;
  eyebrow: string;
  title: string;
  intro?: string;
  level?: 1 | 2;
}) {
  const Title = level === 1 ? "h1" : "h2";
  return (
    <div className="mx-auto max-w-2xl text-center">
      <p className="text-sm font-bold tracking-wide text-brand uppercase dark:text-brand-light">
        {eyebrow}
      </p>
      <Title
        id={id}
        className="mt-3 text-3xl leading-tight font-extrabold tracking-tight sm:text-[2.375rem]"
      >
        {title}
      </Title>
      {intro ? <p className="gh-muted mt-4 text-lg leading-relaxed">{intro}</p> : null}
    </div>
  );
}
