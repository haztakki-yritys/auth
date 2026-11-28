@php
    use Illuminate\Contracts\Support\Htmlable;
    use Illuminate\Support\Facades\App;
    use Illuminate\Support\Facades\Config;
    use Illuminate\Support\Facades\Lang;
@endphp

<!DOCTYPE html>
<html lang="{{ str_replace('_', '-', App::getLocale()) }}">
    <head>
        <meta charset="utf-8">
        <meta content="width=device-width, initial-scale=1" name="viewport">
    </head>
    <body style="margin: 0; padding: 24px; background-color: #ffffff; color: #18181b; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; font-size: 16px; line-height: 1.5;">
        <div style="max-width: 560px;">
            <p style="margin: 0 0 24px; color: #71717a; font-size: 14px; font-weight: 600;">{{ Config::get('app.name') }}</p>

            @foreach ($introLines as $line)
                @if ($line instanceof Htmlable)
                    {{ $line }}
                @else
                    <p style="margin: 0 0 16px;">{{ $line }}</p>
                @endif
            @endforeach

            @isset($actionText)
                <p style="margin: 24px 0;">
                    <a href="{{ $actionUrl }}" style="display: inline-block; padding: 10px 16px; border-radius: 6px; background-color: #18181b; color: #ffffff; font-weight: 600; text-decoration: none;">{{ $actionText }}</a>
                </p>
            @endisset

            @foreach ($outroLines as $line)
                <p style="margin: 0 0 16px;">{{ $line }}</p>
            @endforeach

            @isset($actionText)
                <p style="margin: 32px 0 0; color: #a1a1aa; font-size: 12px;">
                    {{ Lang::get('If the button doesn\'t work, copy this link into your browser:') }}
                    <a href="{{ $actionUrl }}" style="color: #a1a1aa; word-break: break-all;">{{ $displayableActionUrl }}</a>
                </p>
            @endisset
        </div>
    </body>
</html>
