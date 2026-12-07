<?php

namespace App\Http\Controllers;

use App\Services\ReceiptSigner;
use Illuminate\Http\Request;

class ReceiptController extends Controller
{
    public function store(Request $request, ReceiptSigner $signer)
    {
        $data = $request->validate(['order_id' => 'required|string', 'total' => 'required|numeric']);
        return response()->json(['receipt' => $signer->sign($data)]);
    }
}
