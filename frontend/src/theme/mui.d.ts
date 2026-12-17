import '@mui/material/styles';
import '@mui/material/Typography';
import type { CSSProperties } from 'react';

export interface CrystallineHeaderPalette {
  background: string;
  backgroundOpaque: string;
  text: string;
  border: string;
  blur: string;
  height: number;
}

export interface CrystallineSidebarPalette {
  background: string;
  app: string;
  page: string;
  pageColor: string;
  activeBackground: string;
  hoverBackground: string;
  textActive: string;
  textInactive: string;
  textSection: string;
  textSectionInactive: string;
  divider: string;
  iconActive: string;
  iconInactive: string;
  chevronOpen: string;
  chevronClosed: string;
  scrollbarThumb: string;
  width: number;
}

declare module '@mui/material/styles' {
  interface Palette {
    header: CrystallineHeaderPalette;
    sidebar: CrystallineSidebarPalette;
    crystalline: Record<string, string>;
  }

  interface PaletteOptions {
    header?: Partial<CrystallineHeaderPalette>;
    sidebar?: Partial<CrystallineSidebarPalette>;
    crystalline?: Record<string, string>;
  }

  interface TypographyVariants {
    eyebrow: CSSProperties;
  }

  interface TypographyVariantsOptions {
    eyebrow?: CSSProperties;
  }
}

declare module '@mui/material/Typography' {
  interface TypographyPropsVariantOverrides {
    eyebrow: true;
  }
}
