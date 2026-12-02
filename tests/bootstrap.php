<?php

declare(strict_types=1);

// Minimal stubs so unit tests can load module classes without a full OpenEMR tree.
spl_autoload_register(static function (string $class): void {
    $prefix = 'OpenEMR\\Modules\\UserActivation\\';
    if (!str_starts_with($class, $prefix)) {
        return;
    }
    $relative = str_replace('\\', '/', substr($class, strlen($prefix)));
    $path = dirname(__DIR__) . '/src/' . $relative . '.php';
    if (is_file($path)) {
        require_once $path;
    }
});

if (!function_exists('xl')) {
    function xl(string $s): string
    {
        return $s;
    }
}

if (!function_exists('sqlStatement')) {
    function sqlStatement(string $sql, array $binds = [])
    {
        return true;
    }
}

if (!function_exists('sqlQuery')) {
    function sqlQuery(string $sql, array $binds = [])
    {
        return null;
    }
}

if (!function_exists('sqlFetchArray')) {
    function sqlFetchArray($stmt)
    {
        return false;
    }
}

if (!function_exists('privQuery')) {
    function privQuery(string $sql, array $binds = [])
    {
        return null;
    }
}

if (!function_exists('privStatement')) {
    function privStatement(string $sql, array $binds = [])
    {
        return true;
    }
}
