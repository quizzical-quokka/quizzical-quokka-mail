<?php
// Roundcube treats a leading slash as a path relative to the active skin.
// These paths are relative to /webmail/ and work with the packaged Elastic skin.
$config['product_name'] = 'Quizzical Quokka Mail';
$config['display_product_info'] = 1;
$config['skin_logo'] = [
    '*' => 'brand/quokka.png',
    '[dark]' => 'brand/quokka.png',
    '[small]' => 'brand/quokka.png',
    '[small-dark]' => 'brand/quokka.png',
    '[print]' => 'brand/quokka.png',
    '[favicon]' => 'brand/favicon.png',
];
$config['blankpage_url'] = 'brand/empty.html';
