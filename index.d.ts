export type DisallowedTagsMode = 'discard' | 'completelyDiscard' | 'escape' | 'recursiveEscape';

export interface AllowedAttributeObject {
  name: string;
  multiple?: boolean;
  values: string[];
}

export type AllowedAttribute = string | AllowedAttributeObject;

export interface Tag {
  tagName: string;
  attribs: Record<string, string>;
  text?: string;
}

export type Transformer = (tagName: string, attribs: Record<string, string>) => Tag;

export interface IFrame {
  tag: string;
  attribs: Record<string, string>;
  text: string;
  mediaChildren: IFrame[];
}

export interface IOptions {
  allowedTags?: string[] | false;
  disallowedTagsMode?: DisallowedTagsMode;
  allowedAttributes?: Record<string, AllowedAttribute[]> | false;
  selfClosing?: string[];
  allowedSchemes?: string[];
  allowedSchemesByTag?: Record<string, string[]>;
  allowedSchemesAppliedToAttributes?: string[];
  allowProtocolRelative?: boolean;
  allowedClasses?: Record<string, boolean | Array<string | RegExp>>;
  allowedStyles?: Record<string, Record<string, RegExp[]>>;
  nonTextTags?: string[];
  enforceHtmlBoundary?: boolean;
  nestingLimit?: number;
  allowedIframeHostnames?: string[];
  allowedIframeDomains?: string[];
  allowedIframeRelativeUrls?: boolean;
  allowedScriptHostnames?: string[];
  allowedScriptDomains?: string[];
  transformTags?: Record<string, string | Transformer>;
  exclusiveFilter?: (frame: IFrame) => boolean;
  textFilter?: (text: string, tagName: string) => string;
}

export interface ReusableSanitizer {
  (dirty: string): string;
  sanitize(dirty: string): string;
}

export interface SanitizeHtmlFn {
  (dirty: string, options?: IOptions): string;
  defaults: Readonly<Required<Pick<
    IOptions,
    | 'allowedTags'
    | 'disallowedTagsMode'
    | 'allowedAttributes'
    | 'selfClosing'
    | 'allowedSchemes'
    | 'allowedSchemesByTag'
    | 'allowedSchemesAppliedToAttributes'
    | 'allowProtocolRelative'
    | 'nonTextTags'
    | 'enforceHtmlBoundary'
    | 'allowedIframeRelativeUrls'
  >>>;
  simpleTransform(newTagName: string, attribs?: Record<string, string>, merge?: boolean): Transformer;
  createSanitizer(options?: IOptions): ReusableSanitizer;
  sanitizeHtml: SanitizeHtmlFn;
  default: SanitizeHtmlFn;
}

declare const sanitizeHtml: SanitizeHtmlFn;
export = sanitizeHtml;
