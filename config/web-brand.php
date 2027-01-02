<?php
// Roundcube treats a leading slash as a path relative to the active skin.
// These paths are relative to /webmail/ and work with the packaged Elastic skin.
$brand = json_decode(file_get_contents(__DIR__ . '/brand.json'), true);
$name = is_array($brand) && isset($brand['name']) && is_string($brand['name'])
    ? $brand['name']
    : 'Quizzical Quokka Mail';
$light = is_array($brand) && isset($brand['light_logo']) && is_string($brand['light_logo'])
    ? $brand['light_logo']
    : 'logo-light.png';
$dark = is_array($brand) && isset($brand['dark_logo']) && is_string($brand['dark_logo'])
    ? $brand['dark_logo']
    : 'logo-dark.png';
$favicon = is_array($brand) && isset($brand['favicon']) && is_string($brand['favicon'])
    ? $brand['favicon']
    : 'favicon.png';
$config['product_name'] = $name . ' Webmail';
$config['display_product_info'] = 1;
$config['skin_logo'] = [
    '*' => 'brand/' . $light,
    '[dark]' => 'brand/' . $dark,
    '[small]' => 'brand/' . $light,
    '[small-dark]' => 'brand/' . $dark,
    '[print]' => 'brand/' . $light,
    '[favicon]' => 'brand/' . $favicon,
];
$config['blankpage_url'] = 'brand/empty.html';
