import { bootstrapApplication } from '@angular/platform-browser';
import { App } from './app/app';
import { appConfig } from './app/app.config';
import { apply, initialTheme } from './app/core/theme';

apply(initialTheme());
bootstrapApplication(App, appConfig).catch((err) => console.error(err));
