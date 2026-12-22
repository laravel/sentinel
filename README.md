# Laravel Sentinel

## Introduction

Sentinel provides route middleware that blocks public access to a Laravel application running in the `local` environment, such as through an Expose or ngrok tunnel. Outside the `local` environment, the default driver allows every request, so Sentinel does not replace authentication or authorization.

## Installation

```bash
composer require laravel/sentinel
```

## Usage

Add the middleware to any route you want to protect:

```php
use Illuminate\Support\Facades\Route;
use Laravel\Sentinel\Http\Middleware\SentinelMiddleware;

Route::get('/debug', fn () => 'Debug')
    ->middleware(SentinelMiddleware::class);
```

In the `local` environment, requests from a public IP address that arrive through a [trusted proxy](https://laravel.com/docs/requests#configuring-trusted-proxies) receive a `401` response. If a request arrives through an Expose or ngrok host and you have not configured trusted proxies, Sentinel throws an exception that explains how to fix it.

## Contributing

Thank you for considering contributing to Sentinel! The contribution guide can be found in the [Laravel documentation](https://laravel.com/docs/contributions).

## Code of Conduct

In order to ensure that the Laravel community is welcoming to all, please review and abide by the [Code of Conduct](https://laravel.com/docs/contributions#code-of-conduct).

## Security Vulnerabilities

Please review [our security policy](https://github.com/laravel/sentinel/security/policy) on how to report security vulnerabilities.

## License

Laravel Sentinel is open-sourced software licensed under the [MIT license](LICENSE.md).
