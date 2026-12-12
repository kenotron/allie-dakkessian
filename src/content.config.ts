import { defineCollection, z } from 'astro:content';
import { glob } from 'astro/loaders';

const books = defineCollection({
  loader: glob({ pattern: '**/*.md', base: './src/content/books' }),
  schema: z.object({
    order: z.number(),
    title: z.string(),
    anchor: z.string(),
    kicker: z.string(),
    shortTag: z.string(),
    series: z.string(),
    spec2Label: z.string(),
    spec2Value: z.string(),
    spec3Label: z.string(),
    spec3Value: z.string(),
    theme: z.enum(['charcoal', 'vellum']),
    cover: z.string(),
    backdrop: z.string().optional(),
    pullquote: z.string(),
    synopsis: z.string(),
    excerpt: z.string(),
    excerptNote: z.string(),
    buyUrl: z.string().optional(),
    buyLabel: z.string().default('Order on Amazon'),
    audibleUrl: z.string().optional(),
    audibleLabel: z.string().optional(),
    royalRoadUrl: z.string().optional(),
    spotifyUrl: z.string().optional(),
    pinterestUrl: z.string().optional(),
  }),
});

const writing = defineCollection({
  loader: glob({ pattern: '**/*.md', base: './src/content/writing' }),
  schema: z.object({
    order: z.number(),
    title: z.string(),
    venue: z.string(),
    category: z.enum(['journal', 'short', 'essay']),
    summary: z.string(),
    linkLabel: z.string(),
    url: z.string().optional(),
  }),
});

const studio = defineCollection({
  loader: glob({ pattern: '**/*.md', base: './src/content/studio' }),
  schema: z.object({
    order: z.number(),
    title: z.string(),
    plateLabel: z.string(),
    image: z.string(),
  }),
});

const forthcoming = defineCollection({
  loader: glob({ pattern: '**/*.md', base: './src/content/forthcoming' }),
  schema: z.object({
    order: z.number(),
    stage: z.string(),
    title: z.string(),
    description: z.string(),
  }),
});

const signings = defineCollection({
  loader: glob({ pattern: '**/*.md', base: './src/content/signings' }),
  schema: z.object({
    order: z.number(),
    name: z.string(),
    detail: z.string().optional(),
    location: z.string(),
  }),
});

export const collections = { books, writing, studio, forthcoming, signings };
