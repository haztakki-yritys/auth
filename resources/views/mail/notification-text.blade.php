@php
    use Illuminate\Support\Facades\Config;
@endphp
{{ Config::get('app.name') }}

@foreach ($introLines as $line)
{!! $line !!}

@endforeach
@isset($actionText)
{!! $actionText !!}: {!! $actionUrl !!}

@endisset
@foreach ($outroLines as $line)
{!! $line !!}

@endforeach
