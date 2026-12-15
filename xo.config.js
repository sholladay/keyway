import tidy from 'eslint-config-tidy';

export default [
    ...tidy,
    {
        rules : {
            'jsdoc/require-asterisk-prefix' : ['off'],
            'no-await-in-loop'              : ['off'],
            'unicorn/default-export-style'  : ['off']
        }
    }
];
