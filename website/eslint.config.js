import firebaseRulesPlugin from '@firebase/eslint-plugin-security-rules';

export default [
  {
    ignores: [
      'dist/**/*',
      'node_modules/**/*',
      'src/**/*',
      'website/src/**/*',
      'website/public/**/*',
      'website/**/*.ts',
      'website/**/*.tsx',
    ],
  },
  firebaseRulesPlugin.configs['flat/recommended'],
];
